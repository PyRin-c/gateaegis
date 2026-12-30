use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::ops::Bound;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::super::{Head, Layout, invalid_data, storage};
use super::source::{Segment, Snapshot, verify_copy};
use super::{Code, Status, StorageSettings};

const STATE: &str = ".gateaegis-audit-delivery-state.json";
const INITIALIZED: &str = ".gateaegis-audit-delivery-initialized";
const STAGED: &str = ".gateaegis-audit-spooling";
const STATE_TEMP: &str = ".gateaegis-audit-delivery-tmp-";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    version: u8,
    binding: String,
    pub pin: Option<String>,
    pub captured: u64,
    pub external: u64,
    pub siem: u64,
    pub siem_record: u64,
    pub incident: u64,
    pub pending: Option<Incident>,
    deferred: Option<Incident>,
    observed: [Option<Code>; 4],
    pub status: Status,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Incident {
    pub status: Status,
    pub observations: u64,
}

impl State {
    pub fn summarize(&mut self) {
        self.status.queued_sequence = self.captured;
        self.status.storage_sequence = self.external;
        self.status.siem_sequence = self.siem;
        self.status.siem_record_sequence = self.siem_record;
        self.status.pending_notifications =
            u8::from(self.pending.is_some()) + u8::from(self.deferred.is_some());
    }

    pub fn record_incident(&mut self) {
        let errors = self.status.alerts();
        if self.observed != errors && errors.iter().any(Option::is_some) {
            let mut status = self.status.clone();
            status.notification_error = None;
            status.pending_notifications = 0;
            if self.pending.is_some() {
                let observations = self
                    .deferred
                    .as_ref()
                    .map_or(1, |incident| incident.observations.saturating_add(1));
                self.deferred = Some(Incident {
                    status,
                    observations,
                });
            } else {
                self.incident = self.incident.saturating_add(1);
                self.pending = Some(Incident {
                    status,
                    observations: 1,
                });
            }
        }
        self.observed = errors;
        self.summarize();
    }

    pub fn acknowledge_incident(&mut self) {
        self.pending = self.deferred.take();
        if self.pending.is_some() {
            self.incident = self.incident.saturating_add(1);
        }
        self.summarize();
    }

    pub fn checkpoint(&self) -> Result<Head, Code> {
        self.pin
            .as_deref()
            .map_or(Ok(Head::default()), str::parse)
            .map_err(|_| Code::SpoolIntegrity)
    }

    pub fn validate(&self, snapshot: &Snapshot) -> Result<(), Code> {
        if self.captured < self.external
            || self.captured < self.siem
            || !(self.siem..=self.captured).contains(&self.siem_record)
            || (self.siem_record > self.siem
                && snapshot
                    .segments
                    .range((Bound::Excluded(self.siem), Bound::Unbounded))
                    .next()
                    .is_none_or(|(&end, _)| self.siem_record >= end))
            || [self.captured, self.external, self.siem]
                .into_iter()
                .any(|end| end != 0 && !snapshot.segments.contains_key(&end))
        {
            return Err(Code::SourceIntegrity);
        }
        Ok(())
    }

    fn released(&self) -> u64 {
        self.external.min(self.siem)
    }

    pub fn refresh_counts(&mut self, snapshot: &Snapshot) {
        let pending = snapshot.segments.range((
            Bound::Excluded(self.released()),
            Bound::Included(self.captured),
        ));
        self.status.pending_segments = pending.clone().count();
        self.status.pending_bytes = pending.fold(0u64, |total, (_, segment)| {
            total.saturating_add(segment.len)
        });
        self.status.unqueued_segments = snapshot
            .segments
            .range((Bound::Excluded(self.captured), Bound::Unbounded))
            .count();
    }
}

pub(super) struct Spool {
    pub layout: Layout,
}

impl Spool {
    pub fn open_state(&self, binding: &str) -> io::Result<State> {
        self.remove_interrupted_writes()
            .map_err(|_| io::Error::other("could not recover interrupted audit queue writes"))?;
        let state = self.state(binding)?;
        let marker = self.layout.directory.join(INITIALIZED);
        if !storage::exists(&marker)? {
            self.save(&state)?;
            storage::publish_prefixed(
                &marker,
                &mut &b"gateaegis-audit-delivery-v1\n"[..],
                false,
                STATE_TEMP,
            )?;
        }
        Ok(state)
    }

    pub fn state(&self, binding: &str) -> io::Result<State> {
        let path = self.layout.directory.join(STATE);
        if !storage::exists(&path)? {
            if storage::exists(&self.layout.directory.join(INITIALIZED))? {
                return Err(invalid_data("initialized audit delivery state is missing"));
            }
            return Ok(State {
                version: 1,
                binding: binding.to_owned(),
                pin: None,
                captured: 0,
                external: 0,
                siem: 0,
                siem_record: 0,
                incident: 0,
                pending: None,
                deferred: None,
                observed: [None; 4],
                status: Status::default(),
            });
        }
        let data = super::read_input(&path, 8192)?;
        let state: State = serde_json::from_slice(&data)?;
        if state.version != 1 || state.binding != binding || state.checkpoint().is_err() {
            return Err(invalid_data(
                "audit delivery state and configuration disagree",
            ));
        }
        Ok(state)
    }

    pub fn save(&self, state: &State) -> io::Result<()> {
        let data = serde_json::to_vec(state)?;
        storage::publish_prefixed(
            &self.layout.directory.join(STATE),
            &mut data.as_slice(),
            true,
            STATE_TEMP,
        )
    }

    pub fn capture(
        &self,
        state: &mut State,
        snapshot: &Snapshot,
        settings: &StorageSettings,
    ) -> Result<(), Code> {
        self.remove_interrupted_writes()?;
        self.cleanup(state, snapshot)?;
        let pending = self
            .layout
            .segments_bounded(settings.max_segments)
            .map_err(|_| Code::SpoolIntegrity)?;
        let mut used = verify_queue(state, snapshot, &pending)?;
        let range = (Bound::Excluded(state.captured), Bound::Unbounded);
        for (&end, segment) in snapshot.segments.range(range) {
            if !pending.contains_key(&end) {
                if segment.len > settings.max_pending_bytes.saturating_sub(used) {
                    return Err(Code::SpoolFull);
                }
                self.stage(segment)?;
                used += segment.len;
            }
            let previous = state.captured;
            state.captured = end;
            if self.save(state).is_err() {
                state.captured = previous;
                return Err(Code::SpoolUnavailable);
            }
        }
        if used > settings.max_pending_bytes {
            return Err(Code::SpoolFull);
        }
        Ok(())
    }

    fn remove_interrupted_writes(&self) -> Result<(), Code> {
        for entry in self
            .layout
            .directory
            .read_dir()
            .map_err(|_| Code::SpoolUnavailable)?
        {
            let entry = entry.map_err(|_| Code::SpoolUnavailable)?;
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|name| name.starts_with(STAGED) || name.starts_with(STATE_TEMP))
            {
                fs::remove_file(entry.path()).map_err(|_| Code::SpoolUnavailable)?;
            }
        }
        Ok(())
    }

    pub fn cleanup(&self, state: &State, snapshot: &Snapshot) -> Result<(), Code> {
        for (&end, segment) in snapshot.segments.range(..=state.released()) {
            let path = self.layout.segment(end);
            if storage::exists(&path).map_err(|_| Code::SpoolUnavailable)? {
                let file = storage::read_file(&path).map_err(|_| Code::SpoolIntegrity)?;
                verify_copy(file, segment).map_err(|_| Code::SpoolIntegrity)?;
                fs::remove_file(&path).map_err(|_| Code::SpoolUnavailable)?;
                storage::sync_parent(&path).map_err(|_| Code::SpoolUnavailable)?;
            }
        }
        Ok(())
    }

    fn stage(&self, segment: &Segment) -> Result<(), Code> {
        let target = self.layout.segment(segment.head.sequence);
        let source = storage::read_file(&segment.path).map_err(|_| Code::SourceUnavailable)?;
        let mut source = source.take(segment.len.saturating_add(1));
        let mut builder = tempfile::Builder::new();
        builder.prefix(STAGED);
        let mut temp = builder
            .tempfile_in(&self.layout.directory)
            .map_err(|_| Code::SpoolUnavailable)?;
        io::copy(&mut source, temp.as_file_mut()).map_err(|_| Code::SpoolUnavailable)?;
        temp.flush().map_err(|_| Code::SpoolUnavailable)?;
        verify_copy(temp.reopen().map_err(|_| Code::SpoolUnavailable)?, segment)
            .map_err(|_| Code::SpoolIntegrity)?;
        temp.as_file()
            .sync_all()
            .map_err(|_| Code::SpoolUnavailable)?;
        temp.persist_noclobber(&target)
            .map_err(|_| Code::SpoolUnavailable)?;
        storage::sync_parent(&target).map_err(|_| Code::SpoolUnavailable)
    }
}

fn verify_queue(
    state: &State,
    snapshot: &Snapshot,
    pending: &BTreeMap<u64, PathBuf>,
) -> Result<u64, Code> {
    let mut used = 0u64;
    let next = snapshot
        .segments
        .range((Bound::Excluded(state.captured), Bound::Unbounded))
        .next()
        .map(|(&end, _)| end);
    for (&end, path) in pending {
        let segment = snapshot.segments.get(&end).ok_or(Code::SpoolIntegrity)?;
        if end > state.captured && Some(end) != next {
            return Err(Code::SpoolIntegrity);
        }
        verify_copy(
            storage::read_file(path).map_err(|_| Code::SpoolIntegrity)?,
            segment,
        )
        .map_err(|_| Code::SpoolIntegrity)?;
        used = used.checked_add(segment.len).ok_or(Code::SpoolFull)?;
    }
    let needed = snapshot.segments.range((
        Bound::Excluded(state.released()),
        Bound::Included(state.captured),
    ));
    if needed
        .into_iter()
        .any(|(end, _)| !pending.contains_key(end))
    {
        return Err(Code::SpoolIntegrity);
    }
    Ok(used)
}
