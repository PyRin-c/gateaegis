//! Bounded, separately operated delivery of checkpoint-verified audit segments.

mod destination;
mod source;
mod spool;

use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::super::{Head, encode_tag, next_line};
use super::{AuditLogConfig, Layout, Store, invalid_data, journal_name, now_ms, parent, storage};
use crate::security_log::{comparison_path, resolved_path};
use destination::Destination;
use source::{Segment, Snapshot};
use spool::{Spool, State};

/// Provisioned directories, identity, and memory and pending storage limits.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSettings {
    /// Stable, globally unique operator-assigned stream label.
    pub stream: String,
    /// Existing restricted local directory dedicated to the pending queue and state.
    pub spool_directory: PathBuf,
    /// Existing restricted directory on independently administered storage.
    pub destination_directory: PathBuf,
    /// Limit on retained pending segment bytes.
    pub max_pending_bytes: u64,
    /// Limit on the number of sealed segments held in each directory inventory.
    #[serde(default = "default_max_segments")]
    pub max_segments: usize,
    /// Maximum segments sent to each sink per poll.
    #[serde(default = "default_batch")]
    pub segments_per_poll: usize,
    /// Maximum record requests made to the SIEM per poll.
    #[serde(default = "default_record_batch")]
    pub siem_records_per_poll: usize,
}

fn default_max_segments() -> usize {
    65_536
}

fn default_batch() -> usize {
    8
}

fn default_record_batch() -> usize {
    128
}

/// Fixed failure codes used in status, logs, and notifications.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// A rotation raced collection of the source snapshot.
    SourceBusy,
    /// Required source files, keys, or independent storage are inaccessible.
    SourceUnavailable,
    /// Verified history, a segment seal, or a retained pin disagrees.
    SourceIntegrity,
    /// The source sealed inventory exceeded its configured bound.
    SourceInventoryLimit,
    /// A segment could not be queued within the configured capacity.
    SpoolFull,
    /// The queue could not be read or updated.
    SpoolUnavailable,
    /// A queued segment is missing or disagrees with verified history.
    SpoolIntegrity,
    /// The external directory is unavailable or does not support the required operations.
    StorageUnavailable,
    /// The external inventory or contents disagree with verified history or receipts.
    StorageIntegrity,
    /// DNS, TCP, TLS, or HTTP transport failed.
    HttpUnavailable,
    /// The HTTPS request exceeded the deadline.
    HttpTimeout,
    /// The endpoint did not return a 2xx response.
    HttpRejected,
}

/// Delivery counters without paths, tags, credential data or payloads.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// Timestamp of the most recent poll, in Unix milliseconds.
    pub checked_at_ms: u64,
    /// Last independently anchored record verified locally.
    pub checkpoint_sequence: u64,
    /// Latest seal accepted into the local spool.
    pub queued_sequence: u64,
    /// Latest seal confirmed by external storage.
    pub storage_sequence: u64,
    /// Latest seal whose records were all acknowledged by the SIEM.
    pub siem_sequence: u64,
    /// Latest acknowledged SIEM record, including progress inside a segment.
    pub siem_record_sequence: u64,
    /// Segments still awaiting at least one receipt.
    pub pending_segments: usize,
    /// Bytes still awaiting at least one receipt.
    pub pending_bytes: u64,
    /// Number of known sealed segments that have not yet entered the spool.
    pub unqueued_segments: usize,
    /// Latest source failure.
    pub source_error: Option<Code>,
    /// Latest spool failure.
    pub spool_error: Option<Code>,
    /// Latest external storage failure.
    pub storage_error: Option<Code>,
    /// Latest SIEM failure.
    pub siem_error: Option<Code>,
    /// Latest alert webhook failure.
    pub notification_error: Option<Code>,
    /// Number of persisted incident reports awaiting webhook acknowledgement.
    pub pending_notifications: u8,
}

impl Status {
    /// Return whether any delivery component needs attention.
    pub fn degraded(&self) -> bool {
        self.errors().iter().any(Option::is_some)
            || self.notification_error.is_some()
            || self.pending_notifications != 0
    }

    /// Return whether a fault calls for delaying daemon retries.
    /// Snapshot contention and queued notifications use the normal poll interval.
    pub fn has_fault(&self) -> bool {
        self.alerts().iter().any(Option::is_some) || self.notification_error.is_some()
    }

    fn errors(&self) -> [Option<Code>; 4] {
        [
            self.source_error,
            self.spool_error,
            self.storage_error,
            self.siem_error,
        ]
    }

    fn alerts(&self) -> [Option<Code>; 4] {
        let mut errors = self.errors();
        if errors[0] == Some(Code::SourceBusy) {
            errors[0] = None;
        }
        errors
    }
}

/// Fixed delivery channels understood by a transport adapter.
#[derive(Clone, Copy)]
pub enum Sink {
    /// Redacted management/lifecycle event.
    Siem,
    /// Delivery incident report.
    Notification,
}

/// Delivery instance holding its own queue lock for the lifetime of a sender.
pub struct Delivery {
    config: AuditLogConfig,
    settings: StorageSettings,
    destination: Layout,
    spool: Spool,
    state: State,
    _lock: File,
}

/// Read a protected delivery input with a caller-supplied size ceiling.
pub fn read_input(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    storage::read_file(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(invalid_data("audit delivery input exceeds its size limit"));
    }
    Ok(data)
}

/// Refuse Bearer credentials that alias journal material or other delivery inputs.
pub fn separate_credentials(
    config: &AuditLogConfig,
    credentials: [&Path; 2],
    other_inputs: &[&Path],
) -> io::Result<()> {
    let credential_paths = credentials.map(|path| resolved_path(path).map(comparison_path));
    let [left, right] = credential_paths;
    let left = left?;
    let right = right?;
    storage::separate(&left, &right)?;
    for path in other_inputs.iter().copied().chain(journal_paths(config)?) {
        let path = comparison_path(resolved_path(path)?);
        storage::separate(&left, &path)?;
        storage::separate(&right, &path)?;
    }
    Ok(())
}

impl Delivery {
    /// Open a sender, binding its persisted state to an identity and fixed sinks.
    /// `sink_binding` identifies the HTTPS receivers across restarts, independent of their credentials.
    /// `inputs` lists configuration, credential and trust files to keep outside output storage.
    pub fn open(
        config: AuditLogConfig,
        settings: StorageSettings,
        inputs: &[&Path],
        sink_binding: &str,
    ) -> io::Result<Self> {
        let (spool, destination, binding) = layouts(&config, &settings, inputs, sink_binding)?;
        let lock = Layout::new(spool.layout.directory.clone(), "delivery").lock(true)?;
        let state = spool.open_state(&binding)?;
        Ok(Self {
            config,
            settings,
            destination,
            spool,
            state,
            _lock: lock,
        })
    }

    /// Read durable status without acquiring the sender or writer lock.
    pub fn status(
        config: &AuditLogConfig,
        settings: &StorageSettings,
        inputs: &[&Path],
        sink_binding: &str,
    ) -> io::Result<Status> {
        let (spool, _, binding) = layouts(config, settings, inputs, sink_binding)?;
        let mut state = spool.state(&binding)?;
        state.summarize();
        Ok(state.status)
    }

    /// Collect a verified snapshot, stage complete seals, check and advance each
    /// sink independently, then persist receipts before freeing queued bytes.
    pub fn poll(
        &mut self,
        mut send: impl FnMut(Sink, &str, &[u8]) -> Result<(), Code>,
    ) -> io::Result<&Status> {
        self.state.status.checked_at_ms = now_ms();
        self.state.status.source_error = self.run_poll(&mut send).err();
        self.state.summarize();
        self.state.record_incident();
        // Persist the incident ID before attempting its webhook.
        self.spool.save(&self.state)?;
        if let Some(incident) = &self.state.pending {
            let id = format!("{}:incident:{}", self.settings.stream, self.state.incident);
            let body = serde_json::to_vec(&serde_json::json!({
                "version": 1, "id": id, "stream": self.settings.stream,
                "status": incident.status, "observations": incident.observations
            }))?;
            self.state.status.notification_error = send(Sink::Notification, &id, &body).err();
            if self.state.status.notification_error.is_none() {
                self.state.acknowledge_incident();
            }
        } else {
            self.state.status.notification_error = None;
        }
        self.spool.save(&self.state)?;
        Ok(&self.state.status)
    }

    fn run_poll(
        &mut self,
        send: &mut impl FnMut(Sink, &str, &[u8]) -> Result<(), Code>,
    ) -> Result<(), Code> {
        let store = Store::new(&self.config).map_err(|error| source_code(error.kind()))?;
        let snapshot = Snapshot::read(&store, self.state.checkpoint()?, self.settings.max_segments)
            .map_err(|error| source_code(error.kind()))?;
        self.state.validate(&snapshot)?;
        self.state.pin = Some(snapshot.anchor.to_string());
        self.state.status.checkpoint_sequence = snapshot.anchor.sequence;
        let captured = self
            .spool
            .capture(&mut self.state, &snapshot, &self.settings);
        self.state.status.spool_error = captured.err();
        if self
            .state
            .status
            .spool_error
            .is_none_or(|code| code == Code::SpoolFull)
        {
            self.state.status.storage_error = self.send_storage(&snapshot).err();
            self.state.status.siem_error = self.send_siem(&store, &snapshot, send).err();
            if let Err(code) = self.spool.cleanup(&self.state, &snapshot) {
                self.state.status.spool_error = Some(code);
            }
        }
        self.state.refresh_counts(&snapshot);
        let status = &mut self.state.status;
        let limit = self.settings.max_pending_bytes;
        if status.spool_error == Some(Code::SpoolFull)
            && status.storage_error.is_none()
            && status.siem_error.is_none()
            && status.pending_bytes <= limit
            && snapshot
                .segments
                .range((
                    std::ops::Bound::Excluded(self.state.captured),
                    std::ops::Bound::Unbounded,
                ))
                .next()
                .is_none_or(|(_, segment)| segment.len <= limit - status.pending_bytes)
        {
            status.spool_error = None;
        }
        Ok(())
    }

    fn send_storage(&mut self, snapshot: &Snapshot) -> Result<(), Code> {
        let destination = Destination::open(
            &self.settings,
            Layout::new(
                self.destination.directory.clone(),
                journal_name(&self.config.path).ok_or(Code::StorageIntegrity)?,
            ),
        )
        .map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidData {
                Code::StorageIntegrity
            } else {
                Code::StorageUnavailable
            }
        })?;
        let confirmed = destination.reconcile(snapshot, self.state.external)?;
        if confirmed > self.state.captured {
            return Err(Code::StorageIntegrity);
        }
        if confirmed > self.state.external {
            destination.sync()?;
            self.receive_storage(confirmed)?;
        }
        let range = (
            std::ops::Bound::Excluded(self.state.external),
            std::ops::Bound::Included(self.state.captured),
        );
        for (&end, segment) in snapshot
            .segments
            .range(range)
            .take(self.settings.segments_per_poll)
        {
            destination.publish(&self.spool.layout.segment(end), segment)?;
            self.receive_storage(end)?;
        }
        Ok(())
    }

    fn send_siem(
        &mut self,
        store: &Store,
        snapshot: &Snapshot,
        send: &mut impl FnMut(Sink, &str, &[u8]) -> Result<(), Code>,
    ) -> Result<(), Code> {
        let range = (
            std::ops::Bound::Excluded(self.state.siem),
            std::ops::Bound::Included(self.state.captured),
        );
        let mut budget = self.settings.siem_records_per_poll;
        for (&end, segment) in snapshot
            .segments
            .range(range)
            .take(self.settings.segments_per_poll)
        {
            if budget == 0 {
                break;
            }
            let mut file = storage::read_file(&self.spool.layout.segment(end))
                .map_err(|_| Code::SpoolIntegrity)?;
            source::verify_copy(&mut file, segment).map_err(|_| Code::SpoolIntegrity)?;
            file.rewind().map_err(|_| Code::SpoolUnavailable)?;
            let stream = self.settings.stream.clone();
            send_records(
                store,
                segment,
                file,
                &stream,
                self.state.siem_record,
                &mut budget,
                |head, id, body| {
                    send(Sink::Siem, id, body)?;
                    let mut receipt = self.state.clone();
                    receipt.siem_record = head.sequence;
                    if head.sequence == end {
                        receipt.siem = end;
                    }
                    self.save_receipt(receipt)
                },
            )?;
        }
        Ok(())
    }

    fn receive_storage(&mut self, end: u64) -> Result<(), Code> {
        let mut receipt = self.state.clone();
        receipt.external = end;
        self.save_receipt(receipt)
    }

    fn save_receipt(&mut self, receipt: State) -> Result<(), Code> {
        self.spool
            .save(&receipt)
            .map_err(|_| Code::SpoolUnavailable)?;
        self.state = receipt;
        Ok(())
    }
}

fn source_code(kind: io::ErrorKind) -> Code {
    match kind {
        io::ErrorKind::Interrupted => Code::SourceBusy,
        io::ErrorKind::InvalidData => Code::SourceIntegrity,
        io::ErrorKind::FileTooLarge => Code::SourceInventoryLimit,
        _ => Code::SourceUnavailable,
    }
}

fn journal_paths(config: &AuditLogConfig) -> io::Result<impl Iterator<Item = &Path>> {
    let lifecycle = config
        .lifecycle
        .as_deref()
        .ok_or_else(|| invalid_data("audit delivery requires a managed journal"))?;
    Ok([parent(&config.path), parent(&lifecycle.checkpoint_file)]
        .into_iter()
        .chain(lifecycle.archive_directory.as_deref())
        .chain(std::iter::once(config.key_file.as_path()))
        .chain(lifecycle.key_history.iter().map(PathBuf::as_path)))
}

fn layouts(
    config: &AuditLogConfig,
    settings: &StorageSettings,
    inputs: &[&Path],
    sink: &str,
) -> io::Result<(Spool, Layout, String)> {
    let name =
        journal_name(&config.path).ok_or_else(|| invalid_data("invalid audit journal name"))?;
    if settings.stream.is_empty()
        || settings.stream.len() > 64
        || !settings
            .stream
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
        || settings.spool_directory.as_os_str().is_empty()
        || settings.destination_directory.as_os_str().is_empty()
        || settings.max_pending_bytes == 0
        || !(1..=262_144).contains(&settings.max_segments)
        || !(1..=128).contains(&settings.segments_per_poll)
        || !(1..=1024).contains(&settings.siem_records_per_poll)
    {
        return Err(invalid_data("invalid audit delivery storage settings"));
    }
    let spool = storage::directory(&settings.spool_directory)?;
    let output = std::path::absolute(&settings.destination_directory)?;
    let protected = |path: &Path| resolved_path(path).map(comparison_path);
    let spool_key = protected(&spool)?;
    let output_key = protected(&output)?;
    storage::separate(&spool_key, &output_key)?;
    for path in journal_paths(config)?.chain(inputs.iter().copied()) {
        let path = protected(path)?;
        storage::separate(&path, &spool_key)?;
        storage::separate(&path, &output_key)?;
    }
    let binding = serde_json::to_vec(&(settings.stream.as_str(), name, &output, sink))?;
    Ok((
        Spool {
            layout: Layout::new(spool, name),
        },
        Layout::new(output, name),
        encode_tag(&Sha256::digest(binding).into()),
    ))
}

#[derive(Deserialize, Serialize)]
struct Event<'a> {
    timestamp_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    intent_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
}

fn label(value: Option<&str>) -> Option<&str> {
    value.filter(|value| {
        value.len() <= 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    })
}

fn send_records(
    store: &Store,
    segment: &Segment,
    file: File,
    stream: &str,
    acknowledged: u64,
    budget: &mut usize,
    mut send: impl FnMut(Head, &str, &[u8]) -> Result<(), Code>,
) -> Result<(), Code> {
    let mut reader = BufReader::new(file);
    let mut buffer = Vec::new();
    let mut previous = segment.previous;
    let mut key = segment.key;
    while previous.sequence < segment.head.sequence && *budget != 0 {
        let (head, value) = next_line(
            &mut reader,
            &mut buffer,
            previous,
            store
                .keys
                .get(&key)
                .map_err(|error| source_code(error.kind()))?,
        )
        .map_err(|_| Code::SpoolIntegrity)?
        .ok_or(Code::SpoolIntegrity)?;
        if head.sequence == segment.head.sequence && head != segment.head {
            return Err(Code::SpoolIntegrity);
        }
        let mut event: Event<'_> =
            serde_json::from_str(value.get()).map_err(|_| Code::SpoolIntegrity)?;
        if event.kind == Some("key_change") {
            #[derive(Deserialize)]
            struct Transition<'a> {
                next_key: &'a str,
            }
            let transition: Transition<'_> =
                serde_json::from_str(value.get()).map_err(|_| Code::SpoolIntegrity)?;
            key = super::super::decode_tag(transition.next_key).ok_or(Code::SpoolIntegrity)?;
        }
        previous = head;
        if head.sequence <= acknowledged {
            continue;
        }
        event.kind = label(event.kind);
        event.operation = label(event.operation);
        event.result = label(event.result);
        event.reason = label(event.reason);
        let id = format!("{stream}:{head}");
        let body = serde_json::to_vec(&serde_json::json!({
            "version": 1, "id": id, "stream": stream, "sequence": head.sequence, "event": event
        }))
        .map_err(|_| Code::SpoolIntegrity)?;
        send(head, &id, &body)?;
        *budget -= 1;
    }
    Ok(())
}
