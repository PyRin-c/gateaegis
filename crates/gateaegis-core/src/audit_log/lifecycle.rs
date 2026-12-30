//! Segmented audit journal and offline maintenance.

pub mod delivery;
mod scan;
mod storage;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::value::to_raw_value;

use self::scan::{History, KeyId, Keys, key_id};
use self::storage::{BACKUP_CHECKPOINT, Layout, checkpoint, directory, exists, parent, separate};
use super::{
    AuditLog, AuditLogConfig, Head, Journal, MAX_LINE, encode_tag, invalid_data, now_ms,
    open_journal, read_key, scan as scan_legacy,
};

pub(super) use storage::sync_parent;

const MARKER: &[u8] = b"gateaegis-audit-managed-v1\n";
const SEAL_RESERVE: u64 = 512;
const MAX_HISTORICAL_KEYS: usize = 256;

/// Opt-in storage and maintenance settings for the segmented audit journal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLifecycleConfig {
    /// Rotate before an append would exceed this many bytes, including seal overhead.
    pub max_segment_bytes: u64,
    /// Seal a nonempty active journal at this age, including during idle periods.
    pub max_age_seconds: u64,
    /// Current checkpoint on independently administered storage, updated on every durable append.
    pub checkpoint_file: PathBuf,
    /// Optional dedicated archive directory. The running server needs read access after pruning.
    pub archive_directory: Option<PathBuf>,
    /// Minimum sealed-segment age for an explicit archive prune.
    pub retain_seconds: Option<u64>,
    /// Restricted historical and staged successor keys. The original key remains in `key_file`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_history: Vec<PathBuf>,
}

impl AuditLifecycleConfig {
    pub(crate) fn validate(&self, path: &Path) -> io::Result<()> {
        const MAX_SECONDS: u64 = u64::MAX / 1_000;
        if journal_name(path).is_none()
            || self.max_segment_bytes < MAX_LINE as u64 + SEAL_RESERVE
            || !(1..=MAX_SECONDS).contains(&self.max_age_seconds)
            || self.checkpoint_file.file_name().is_none()
            || self.key_history.len() > MAX_HISTORICAL_KEYS
            || self
                .key_history
                .iter()
                .any(|path| path.file_name().is_none())
            || self
                .archive_directory
                .as_ref()
                .is_some_and(|path| path.as_os_str().is_empty())
            || self.retain_seconds.is_some_and(|seconds| {
                self.archive_directory.is_none() || !(1..=MAX_SECONDS).contains(&seconds)
            })
        {
            return Err(invalid_data(
                "invalid audit lifecycle path, rotation, retention or key history",
            ));
        }
        Ok(())
    }
}

fn journal_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    (name.len() <= 120
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte)))
    .then_some(name)
}

pub(super) fn has_marker(path: &Path) -> io::Result<bool> {
    let Some(name) = journal_name(path) else {
        return Ok(false);
    };
    exists(&Layout::new(parent(path).to_owned(), name).marker())
}

struct Store {
    config: AuditLifecycleConfig,
    local: Layout,
    archive: Option<Layout>,
    keys: Keys,
}

impl Store {
    fn new(config: &AuditLogConfig) -> io::Result<Self> {
        let lifecycle = config
            .lifecycle
            .as_deref()
            .ok_or_else(|| invalid_data("audit lifecycle is disabled"))?;
        lifecycle.validate(&config.path)?;
        let name = journal_name(&config.path)
            .ok_or_else(|| invalid_data("invalid active audit file name"))?;
        let local = Layout::new(directory(parent(&config.path))?, name);
        let external = directory(parent(&lifecycle.checkpoint_file))?;
        separate(&local.directory, &external)?;
        let archive = lifecycle
            .archive_directory
            .as_deref()
            .map(directory)
            .transpose()?;
        if let Some(path) = &archive {
            separate(path, &local.directory)?;
            separate(path, &external)?;
        }
        let mut lifecycle = lifecycle.clone();
        lifecycle.checkpoint_file = external.join(
            lifecycle
                .checkpoint_file
                .file_name()
                .ok_or_else(|| invalid_data("audit checkpoint requires a file name"))?,
        );
        if std::iter::once(&config.key_file)
            .chain(&lifecycle.key_history)
            .any(|key| {
                key.canonicalize()
                    .is_ok_and(|key| key == lifecycle.checkpoint_file)
            })
        {
            return Err(invalid_data("audit keys and checkpoint must be distinct"));
        }
        let keys = Keys::load(&config.key_file, &lifecycle.key_history)?;
        Ok(Self {
            config: lifecycle,
            local,
            archive: archive.map(|path| Layout::new(path, name)),
            keys,
        })
    }

    fn marker(&self) -> io::Result<()> {
        let mut bytes = Vec::new();
        storage::read_file(&self.local.marker())?
            .take(MARKER.len() as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes != MARKER {
            return Err(invalid_data("invalid audit lifecycle marker"));
        }
        Ok(())
    }

    fn mark(&self) -> io::Result<()> {
        storage::publish(&self.local.marker(), &mut &MARKER[..], false)
    }

    fn lock(&self) -> io::Result<File> {
        self.marker()?;
        self.local.lock(false)
    }

    fn checkpoint(&self) -> io::Result<Head> {
        checkpoint(&self.config.checkpoint_file)
    }

    fn scan(&self, anchor: Head, pin: Option<Head>) -> io::Result<History> {
        scan::scan(&self.local, self.archive.as_ref(), &self.keys, anchor, pin)
    }

    fn verified(&self, pin: Option<Head>) -> io::Result<History> {
        let anchor = self.checkpoint()?;
        let history = self.scan(anchor, pin)?;
        history.require_head(anchor)?;
        Ok(history)
    }

    fn independent_layout(&self, path: &Path) -> io::Result<Layout> {
        let path = directory(path)?;
        separate(&path, &self.local.directory)?;
        separate(&path, parent(&self.config.checkpoint_file))?;
        if let Some(archive) = &self.archive {
            separate(&path, &archive.directory)?;
        }
        Ok(Layout::new(
            path,
            journal_name(&self.local.active())
                .ok_or_else(|| invalid_data("invalid audit file name"))?,
        ))
    }
}

/// Report used by `audit inspect`. Intent counts include interrupted operations
/// whose observable effects must be checked before retrying them.
#[derive(Debug, Serialize)]
pub struct AuditStatus {
    /// Latest verified local head.
    pub head: String,
    /// Independent checkpoint.
    pub checkpoint: String,
    /// One of `matched`, `unanchored_tail`, or `checkpoint_missing_from_chain`.
    pub checkpoint_status: &'static str,
    /// Number of sealed segments available locally or in the archive.
    pub sealed_segments: usize,
    /// Whether startup must finish moving an already sealed active file.
    pub active_sealed: bool,
    /// Fingerprint of the key authorized to sign the next record.
    pub active_key_id: String,
    /// Number of intents without a linked outcome.
    pub incomplete_intents: u64,
    /// Up to 32 incomplete intent sequence numbers.
    pub incomplete_intent_examples: Vec<u64>,
}

/// Initialize an empty journal or adopt a verified legacy journal. An expected
/// legacy checkpoint pins the migration to an independently checked starting state.
pub fn initialize(config: &AuditLogConfig, expected: Option<&str>) -> io::Result<String> {
    let store = Store::new(config)?;
    let _lock = store.local.lock(true)?;
    if exists(&store.local.marker())?
        || !store.local.segments()?.is_empty()
        || store
            .archive
            .as_ref()
            .map(Layout::segments)
            .transpose()?
            .is_some_and(|segments| !segments.is_empty())
    {
        return Err(invalid_data(
            "audit journal already managed; use inspection or restore",
        ));
    }
    let active = store.local.active();
    let mut file = open_journal(&active, true)?;
    let key = store.keys.get(&store.keys.genesis)?;
    let expected = expected.map(str::parse::<Head>).transpose()?;
    let head = scan_legacy(&mut file, key, expected)?;
    if head != expected.unwrap_or_default() {
        return Err(invalid_data(
            "legacy migration requires its exact current checkpoint",
        ));
    }
    file.sync_all()?;
    sync_parent(&active)?;
    let history = store.scan(head, None)?;
    history.require_head(head)?;
    if exists(&store.config.checkpoint_file)? {
        history.require_head(store.checkpoint()?)?;
    } else {
        storage::write_checkpoint(&store.config.checkpoint_file, head, false)?;
    }
    store.mark()?;
    Ok(head.to_string())
}

pub(super) fn preflight(config: &AuditLogConfig) -> io::Result<()> {
    let store = Store::new(config)?;
    // A live writer owns the lock and verifies its checkpoint. Opening that
    // file here could race its atomic replacement or prevent it on Windows.
    match store.lock() {
        Ok(_lock) => store.verified(None).map(|_| ()),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => Ok(()),
        Err(error) => Err(error),
    }
}

/// Verify all managed segments against the independent checkpoint and an optional older pin.
pub fn verify_lifecycle(
    config: &AuditLogConfig,
    pin: Option<&str>,
    pin_file: Option<&Path>,
) -> io::Result<String> {
    let store = Store::new(config)?;
    let _lock = store.lock()?;
    let pin = match (pin, pin_file) {
        (Some(pin), None) => Some(pin.parse()?),
        (None, Some(path)) => Some(checkpoint(path)?),
        (None, None) => None,
        (Some(_), Some(_)) => return Err(invalid_data("use only one audit checkpoint pin")),
    };
    store.verified(pin).map(|history| history.head.to_string())
}

/// Inspect the authenticated history and surface checkpoint gaps and incomplete operations.
pub fn inspect(config: &AuditLogConfig) -> io::Result<AuditStatus> {
    let store = Store::new(config)?;
    let _lock = store.lock()?;
    let anchor = store.checkpoint()?;
    let history = store.scan(anchor, None)?;
    let status = if history.head == anchor {
        "matched"
    } else if history.anchor_found {
        "unanchored_tail"
    } else {
        "checkpoint_missing_from_chain"
    };
    Ok(AuditStatus {
        head: history.head.to_string(),
        checkpoint: anchor.to_string(),
        checkpoint_status: status,
        sealed_segments: history.segments.len(),
        active_sealed: history.seal_ms.is_some(),
        active_key_id: encode_tag(&history.key),
        incomplete_intents: history.intents.count,
        incomplete_intent_examples: history.intents.examples,
    })
}

/// Export the verified head as a small, non-overwriting checkpoint file.
pub fn export_checkpoint(config: &AuditLogConfig, destination: &Path) -> io::Result<String> {
    let store = Store::new(config)?;
    let _lock = store.lock()?;
    let head = store.verified(None)?.head;
    let outside = store.independent_layout(parent(destination))?;
    let name = destination
        .file_name()
        .ok_or_else(|| invalid_data("checkpoint export requires a file name"))?;
    storage::write_checkpoint(&outside.directory.join(name), head, false)?;
    Ok(head.to_string())
}

/// Adopt exactly one fully authenticated local record after an interrupted checkpoint
/// update. Both the old independent checkpoint and proposed head must be supplied.
pub fn reconcile_checkpoint(
    config: &AuditLogConfig,
    previous: &str,
    candidate: &str,
) -> io::Result<String> {
    let store = Store::new(config)?;
    let _lock = store.lock()?;
    let anchor = store.checkpoint()?;
    let history = store.scan(anchor, None)?;
    if previous.parse::<Head>()? != anchor
        || !history.anchor_found
        || anchor.sequence.checked_add(1) != Some(history.head.sequence)
        || candidate.parse::<Head>()? != history.head
    {
        return Err(invalid_data(
            "audit reconciliation requires the verified single-record successor",
        ));
    }
    let active = store.local.active();
    open_journal(&active, false)?.sync_all()?;
    sync_parent(&active)?;
    storage::write_checkpoint(&store.config.checkpoint_file, history.head, true)?;
    Ok(history.head.to_string())
}

pub(super) struct Managed {
    store: Store,
    _lock: File,
    first_ms: Option<u64>,
    used_keys: BTreeSet<KeyId>,
    pub(super) anchored: Head,
    pub(super) rotations: u64,
}

impl Managed {
    pub(super) fn config(&self) -> &AuditLifecycleConfig {
        &self.store.config
    }

    pub(super) fn should_rotate(&self, length: u64, predicted: u64, now: u64) -> bool {
        length > 0
            && (predicted.saturating_add(SEAL_RESERVE) > self.config().max_segment_bytes
                || self.first_ms.is_some_and(|first| {
                    now.saturating_sub(first) >= self.config().max_age_seconds * 1_000
                }))
    }

    pub(super) fn require_checkpoint(&self, expected: Head) -> io::Result<()> {
        if self.store.checkpoint()? != expected {
            return Err(invalid_data(
                "independent audit checkpoint changed externally",
            ));
        }
        Ok(())
    }

    pub(super) fn checkpoint(&mut self, head: Head, now: u64) -> io::Result<()> {
        self.require_checkpoint(self.anchored)?;
        storage::write_checkpoint(&self.config().checkpoint_file, head, true)?;
        self.require_checkpoint(head)?;
        self.first_ms.get_or_insert(now);
        self.anchored = head;
        Ok(())
    }
}

pub(super) fn open(config: &AuditLogConfig, session: String) -> io::Result<Journal> {
    let store = Store::new(config)?;
    let lock = store.lock()?;
    let history = store.verified(None)?;
    let path = store.local.active();
    let mut first_ms = history.first_ms;
    if history.seal_ms.is_some() {
        move_sealed(&store.local, history.head)?;
        first_ms = None;
    }
    let mut file = open_journal(&path, true)?;
    let length = file.seek(io::SeekFrom::End(0))?;
    file.sync_all()?;
    sync_parent(&path)?;
    let key = store.keys.get(&history.key)?.clone();
    let mut journal = Journal::new(path, file, length, key, session, history.head);
    journal.managed = Some(Managed {
        store,
        _lock: lock,
        first_ms,
        used_keys: history.used_keys,
        anchored: history.head,
        rotations: 0,
    });
    if history.intents.count > 0 {
        tracing::warn!(target: "gateaegis::audit", incomplete_intents = history.intents.count,
            "verified audit journal has intents without an outcome");
    }
    Ok(journal)
}

fn move_sealed(layout: &Layout, head: Head) -> io::Result<()> {
    let sealed = layout.segment(head.sequence);
    if exists(&sealed)? {
        return Err(invalid_data("sealed audit destination already exists"));
    }
    fs::rename(layout.active(), &sealed)?;
    sync_parent(&sealed)
}

#[derive(Serialize)]
struct MaintenanceRecord<'a> {
    version: u8,
    kind: &'a str,
    timestamp_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_key: Option<String>,
}

impl Journal {
    pub(super) fn maintain(&mut self, now: u64) -> io::Result<()> {
        if let Some(managed) = &self.managed {
            self.check_file(self.length)?;
            managed.require_checkpoint(self.head)?;
            if managed.should_rotate(self.length, self.length, now) {
                self.seal(now)?;
            }
        }
        Ok(())
    }

    pub(super) fn seal(&mut self, now: u64) -> io::Result<()> {
        if self.length == 0 {
            return Ok(());
        }
        let record = to_raw_value(&MaintenanceRecord {
            version: 2,
            kind: "seal",
            timestamp_ms: now,
            next_key: None,
        })?;
        self.commit(&record, now)?;
        let managed = self
            .managed
            .as_mut()
            .ok_or_else(|| invalid_data("audit lifecycle is disabled"))?;
        drop(self.file.take());
        move_sealed(&managed.store.local, self.head)?;
        let file = open_journal(&self.path, true)?;
        file.sync_all()?;
        sync_parent(&self.path)?;
        self.file = Some(file);
        self.length = 0;
        managed.first_ms = None;
        managed.rotations += 1;
        Ok(())
    }
}

/// Authorize a configured successor key by appending a transition signed by the
/// currently active key. The next record uses the successor after restart.
pub fn rotate_key(config: &AuditLogConfig, next: &Path) -> io::Result<String> {
    let logger = AuditLog::open(config)?;
    let next = read_key(next)?;
    let id = key_id(&next);
    logger.run_write(|journal| {
        let managed = journal
            .managed
            .as_ref()
            .ok_or_else(|| invalid_data("audit lifecycle is disabled"))?;
        managed.store.keys.get(&id)?;
        if managed.used_keys.contains(&id) {
            return Err(invalid_data(
                "cannot reactivate a previously used audit key",
            ));
        }
        let now = now_ms();
        journal.seal(now)?;
        let change = to_raw_value(&MaintenanceRecord {
            version: 2,
            kind: "key_change",
            timestamp_ms: now,
            next_key: Some(encode_tag(&id)),
        })?;
        journal.commit(&change, now)?;
        Ok(journal.head.to_string())
    })
}

/// Copy verified sealed segments to the configured archive. Explicit pruning
/// additionally requires a retention duration and a complete, verified archive copy.
pub fn archive(config: &AuditLogConfig, prune: bool) -> io::Result<usize> {
    archive_at(config, prune, now_ms())
}

fn archive_at(config: &AuditLogConfig, prune: bool, now: u64) -> io::Result<usize> {
    let store = Store::new(config)?;
    let _lock = store.lock()?;
    let destination = store
        .archive
        .as_ref()
        .ok_or_else(|| invalid_data("no audit archive configured"))?;
    let retention = if prune {
        Some(
            store
                .config
                .retain_seconds
                .ok_or_else(|| invalid_data("pruning requires retain_seconds"))?
                * 1_000,
        )
    } else {
        None
    };
    let initial = store.verified(None)?;
    for segment in &initial.segments {
        if let Some(local) = &segment.local {
            storage::copy(local, &destination.segment(segment.end))?;
        }
    }
    let verified = store.verified(None)?;
    if verified.head != initial.head {
        return Err(invalid_data("audit checkpoint changed during archival"));
    }
    if let Some(retention) = retention {
        for segment in &verified.segments {
            if let (Some(local), Some(remote)) = (&segment.local, &segment.archived)
                && now.saturating_sub(segment.sealed_ms) >= retention
            {
                if store.checkpoint()? != verified.head {
                    return Err(invalid_data(
                        "independent audit checkpoint changed during pruning",
                    ));
                }
                storage::equal(local, remote)?;
                sync_parent(remote)?;
                fs::remove_file(local)?;
                sync_parent(local)?;
            }
        }
    }
    Ok(verified.segments.len())
}

/// Export a complete, anchored snapshot without keys. The checkpoint is published
/// last so a partially copied backup cannot serve as a restore source.
pub fn backup(config: &AuditLogConfig, destination: &Path) -> io::Result<String> {
    let store = Store::new(config)?;
    let _lock = store.lock()?;
    let target = store.independent_layout(destination)?;
    let history = store.verified(None)?;
    let pin = target.directory.join(BACKUP_CHECKPOINT);
    if exists(&pin)? {
        return Err(invalid_data("audit backup destination already finalized"));
    }
    for segment in &history.segments {
        storage::copy(segment.path()?, &target.segment(segment.end))?;
    }
    let active = store.local.active();
    if exists(&active)? {
        storage::copy(&active, &target.active())?;
    }
    scan::scan(&target, None, &store.keys, history.head, None)?.require_head(history.head)?;
    if store.checkpoint()? != history.head {
        return Err(invalid_data(
            "independent audit checkpoint changed during backup",
        ));
    }
    storage::write_checkpoint(&pin, history.head, false)?;
    Ok(history.head.to_string())
}

/// Verify a backup against the independently stored current checkpoint and copy
/// it into the configured journal directory. Existing files must match exactly.
pub fn restore(config: &AuditLogConfig, source: &Path) -> io::Result<String> {
    let store = Store::new(config)?;
    let _lock = store.local.lock(true)?;
    let marked = exists(&store.local.marker())?;
    if marked {
        store.marker()?;
    }
    let target = store.independent_layout(source)?;
    let anchor = store.checkpoint()?;
    if checkpoint(&target.directory.join(BACKUP_CHECKPOINT))? != anchor {
        return Err(invalid_data(
            "audit backup does not match the independent checkpoint",
        ));
    }
    let history = scan::scan(&target, None, &store.keys, anchor, None)?;
    history.require_head(anchor)?;
    let active = store.local.active();
    let source_active = target.active();
    if marked
        && store
            .verified(None)
            .is_ok_and(|current| current.head == anchor)
    {
        // A restart may already have moved a seal that was still in the active
        // file at backup time. Both layouts represent the same recovered head.
        return Ok(anchor.to_string());
    }
    if exists(&active)? && storage::read_file(&active)?.metadata()?.len() != 0 {
        storage::equal(&source_active, &active)?;
    }
    if !marked {
        // Reserve the destination against a legacy writer before publishing
        // recovered records. An interrupted restore stays gated.
        let legacy = open_journal(&active, true)?;
        store.mark()?;
        drop(legacy);
    }
    for segment in &history.segments {
        storage::copy(segment.path()?, &store.local.segment(segment.end))?;
    }
    if exists(&source_active)? {
        if exists(&active)? && storage::read_file(&active)?.metadata()?.len() == 0 {
            storage::publish(&active, &mut storage::read_file(&source_active)?, true)?;
        } else {
            storage::copy(&source_active, &active)?;
        }
    }
    store.verified(None)?;
    Ok(anchor.to_string())
}

#[cfg(test)]
mod tests;
