use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::super::{Head, encode_tag, invalid_data, next_line, read_key};
use super::storage::{self, Layout};

pub(super) type KeyId = [u8; 32];

pub(super) fn key_id(key: &[u8; 32]) -> KeyId {
    Sha256::digest(key).into()
}

pub(super) struct Keys {
    pub(super) genesis: KeyId,
    keys: BTreeMap<KeyId, Zeroizing<[u8; 32]>>,
}

impl Keys {
    pub(super) fn load(first: &Path, history: &[PathBuf]) -> io::Result<Self> {
        let key = read_key(first)?;
        let genesis = key_id(&key);
        let mut keys = BTreeMap::from([(genesis, key)]);
        for path in history {
            let key = read_key(path)?;
            if keys.insert(key_id(&key), key).is_some() {
                return Err(invalid_data("duplicate audit key in key history"));
            }
        }
        Ok(Self { genesis, keys })
    }

    pub(super) fn get(&self, key: &KeyId) -> io::Result<&Zeroizing<[u8; 32]>> {
        self.keys.get(key).ok_or_else(|| {
            invalid_data(format!(
                "required audit key {} is missing from history",
                encode_tag(key)
            ))
        })
    }
}

#[derive(Deserialize)]
struct Record<'a> {
    version: u8,
    timestamp_ms: u64,
    kind: Option<&'a str>,
    next_key: Option<&'a str>,
    session_id: Option<&'a str>,
    endpoint: Option<&'a str>,
    operation: Option<&'a str>,
    target: Option<&'a str>,
    target_id: Option<String>,
    result: Option<&'a str>,
    intent_sequence: Option<u64>,
}

#[derive(PartialEq, Eq)]
struct Intent {
    endpoint: String,
    operation: String,
    target: String,
    target_id: Option<String>,
}

#[derive(Default)]
pub(super) struct Intents {
    session: String,
    current: BTreeMap<u64, Intent>,
    pub(super) count: u64,
    pub(super) examples: Vec<u64>,
}

impl Intents {
    fn observe(&mut self, sequence: u64, record: Record<'_>) -> io::Result<()> {
        let invalid = || {
            invalid_data(format!(
                "invalid audit intent or outcome at sequence {sequence}"
            ))
        };
        let session = record.session_id.ok_or_else(invalid)?;
        if self.session != session {
            self.finish_session();
            session.clone_into(&mut self.session);
        }
        if record.result != Some("started") && record.intent_sequence.is_none() {
            return Ok(());
        }
        let identity = Intent {
            endpoint: record.endpoint.ok_or_else(invalid)?.to_owned(),
            operation: record.operation.ok_or_else(invalid)?.to_owned(),
            target: record.target.ok_or_else(invalid)?.to_owned(),
            target_id: record.target_id,
        };
        match (record.result, record.intent_sequence) {
            (Some("started"), None) => {
                self.current.insert(sequence, identity);
            }
            (Some(result), Some(intent)) if result != "started" => {
                if self.current.remove(&intent) != Some(identity) {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }

    fn finish_session(&mut self) {
        self.count += self.current.len() as u64;
        self.examples
            .extend(self.current.keys().take(32 - self.examples.len()).copied());
        self.current.clear();
    }
}

pub(super) struct Segment {
    pub(super) end: u64,
    pub(super) local: Option<PathBuf>,
    pub(super) archived: Option<PathBuf>,
    pub(super) sealed_ms: u64,
}

impl Segment {
    pub(super) fn path(&self) -> io::Result<&Path> {
        self.local
            .as_deref()
            .or(self.archived.as_deref())
            .ok_or_else(|| invalid_data("audit segment missing"))
    }
}

pub(super) struct History {
    pub(super) head: Head,
    pub(super) key: KeyId,
    pub(super) used_keys: BTreeSet<KeyId>,
    pub(super) segments: Vec<Segment>,
    pub(super) first_ms: Option<u64>,
    pub(super) seal_ms: Option<u64>,
    pub(super) intents: Intents,
    pub(super) anchor_found: bool,
    pin_found: bool,
}

impl History {
    pub(super) fn new(keys: &Keys, anchor: Head, pin: Option<Head>) -> Self {
        let genesis = Head::default();
        Self {
            head: genesis,
            key: keys.genesis,
            used_keys: BTreeSet::from([keys.genesis]),
            segments: Vec::new(),
            first_ms: None,
            seal_ms: None,
            intents: Intents::default(),
            anchor_found: anchor == genesis,
            pin_found: pin.is_none() || pin == Some(genesis),
        }
    }

    pub(super) fn require_pin(&self) -> io::Result<()> {
        if self.pin_found {
            Ok(())
        } else {
            Err(invalid_data(
                "saved audit checkpoint is not in this journal",
            ))
        }
    }

    pub(super) fn require_head(&self, anchor: Head) -> io::Result<()> {
        if self.head == anchor {
            Ok(())
        } else if self.anchor_found {
            Err(invalid_data(
                "audit has an unanchored tail; inspect before recovery",
            ))
        } else {
            Err(invalid_data(
                "independent audit checkpoint is missing from the verified journal",
            ))
        }
    }

    fn scan_file(
        &mut self,
        file: File,
        keys: &Keys,
        anchor: Head,
        pin: Option<Head>,
    ) -> io::Result<()> {
        self.read_records(file, keys, anchor, pin, ScanMode::Offline)
    }

    pub(super) fn read_records(
        &mut self,
        file: impl Read,
        keys: &Keys,
        anchor: Head,
        pin: Option<Head>,
        mode: ScanMode,
    ) -> io::Result<()> {
        let mut reader = BufReader::new(file);
        let mut buffer = Vec::new();
        self.first_ms = None;
        self.seal_ms = None;
        while mode != ScanMode::ActivePrefix || self.head.sequence < anchor.sequence {
            let Some((head, value)) =
                next_line(&mut reader, &mut buffer, self.head, keys.get(&self.key)?)?
            else {
                break;
            };
            if self.seal_ms.is_some() {
                return Err(invalid_data(
                    "audit record follows a seal in the same segment",
                ));
            }
            let record: Record<'_> = serde_json::from_str(value.get())?;
            let invalid = || {
                invalid_data(format!(
                    "invalid audit record kind at sequence {}",
                    head.sequence
                ))
            };
            match (record.version, record.kind) {
                (1, None) => {
                    self.first_ms.get_or_insert(record.timestamp_ms);
                    if mode == ScanMode::Offline {
                        self.intents.observe(head.sequence, record)?;
                    }
                }
                (2, Some("seal")) if self.first_ms.is_some() => {
                    self.seal_ms = Some(record.timestamp_ms);
                }
                (2, Some("key_change")) => {
                    let next = record
                        .next_key
                        .and_then(super::super::decode_tag)
                        .ok_or_else(invalid)?;
                    keys.get(&next)?;
                    if !self.used_keys.insert(next) {
                        return Err(invalid_data("audit key history reactivates a previous key"));
                    }
                    self.key = next;
                    self.first_ms.get_or_insert(record.timestamp_ms);
                }
                _ => return Err(invalid()),
            }
            self.head = head;
            self.anchor_found |= head == anchor;
            self.pin_found |= pin == Some(head);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanMode {
    Offline,
    Sealed,
    ActivePrefix,
}

pub(super) fn scan(
    local: &Layout,
    archive: Option<&Layout>,
    keys: &Keys,
    anchor: Head,
    pin: Option<Head>,
) -> io::Result<History> {
    let mut history = History::new(keys, anchor, pin);
    let mut local_segments = local.segments()?;
    let mut archived = archive
        .map(Layout::segments)
        .transpose()?
        .unwrap_or_default();
    let ends: BTreeSet<_> = local_segments
        .keys()
        .chain(archived.keys())
        .copied()
        .collect();
    for end in ends {
        let local = local_segments.remove(&end);
        let archived = archived.remove(&end);
        if let (Some(a), Some(b)) = (&local, &archived) {
            storage::equal(a, b)?;
        }
        let mut segment = Segment {
            end,
            local,
            archived,
            sealed_ms: 0,
        };
        history.scan_file(storage::read_file(segment.path()?)?, keys, anchor, pin)?;
        if history.head.sequence != end {
            return Err(invalid_data(
                "audit segment name disagrees with its terminal sequence",
            ));
        }
        segment.sealed_ms = history
            .seal_ms
            .ok_or_else(|| invalid_data("audit segment has no terminal seal"))?;
        history.segments.push(segment);
    }
    // No active file is expected after a rename interrupted before recreation.
    history.first_ms = None;
    history.seal_ms = None;
    let active = local.active();
    if storage::exists(&active)? {
        history.scan_file(storage::read_file(&active)?, keys, anchor, pin)?;
    }
    history.intents.finish_session();
    history.require_pin()?;
    Ok(history)
}
