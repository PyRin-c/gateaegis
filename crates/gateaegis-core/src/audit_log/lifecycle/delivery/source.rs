use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;

use sha2::{Digest, Sha256};

use super::super::scan::{History, KeyId, ScanMode};
use super::super::{Head, Store, invalid_data, storage};

pub(super) struct Segment {
    pub head: Head,
    pub previous: Head,
    pub key: KeyId,
    pub path: PathBuf,
    pub digest: [u8; 32],
    pub len: u64,
}

pub(super) struct Snapshot {
    pub anchor: Head,
    pub segments: BTreeMap<u64, Segment>,
}

type Inventory = BTreeMap<u64, PathBuf>;

fn inventory(store: &Store, limit: usize) -> io::Result<(Inventory, Inventory)> {
    // Archive publishes before pruning. Listing local first lets an in-progress
    // archive copy appear under either name, or under both names.
    Ok((
        store.local.segments_bounded(limit)?,
        store
            .archive
            .as_ref()
            .map(|archive| archive.segments_bounded(limit))
            .transpose()?
            .unwrap_or_default(),
    ))
}

impl Snapshot {
    pub fn read(store: &Store, pin: Head, limit: usize) -> io::Result<Self> {
        store.marker()?;
        for _ in 0..3 {
            let anchor = storage::delivery_checkpoint(&store.config.checkpoint_file)?;
            let names = inventory(store, limit)?;
            match Self::verify(store, anchor, pin, limit, &names) {
                Ok(snapshot) => {
                    let last = names.0.keys().chain(names.1.keys()).max().copied();
                    if let Some(last) = last
                        && last > anchor.sequence
                        && last
                            > storage::delivery_checkpoint(&store.config.checkpoint_file)?.sequence
                    {
                        return Err(invalid_data(
                            "sealed audit segment is ahead of the checkpoint",
                        ));
                    }
                    return Ok(snapshot);
                }
                Err(error) => {
                    // The active file can have moved after we listed the sealed
                    // names. Retry only if names changed or opening raced a rename.
                    if names == inventory(store, limit)?
                        && error.kind() != io::ErrorKind::Interrupted
                    {
                        return Err(error);
                    }
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "audit rotation changed the delivery snapshot",
        ))
    }

    fn verify(
        store: &Store,
        anchor: Head,
        pin: Head,
        limit: usize,
        (local, archive): &(Inventory, Inventory),
    ) -> io::Result<Self> {
        let ends: BTreeSet<_> = local.keys().chain(archive.keys()).copied().collect();
        if ends.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "audit segment inventory limit exceeded",
            ));
        }
        let mut segments = BTreeMap::new();
        let mut history = History::new(&store.keys, anchor, Some(pin));
        let mut newer = None;
        for end in ends {
            if end > anchor.sequence {
                newer = Some(end);
                break;
            }
            let active_copy = local.get(&end);
            let archived_copy = archive.get(&end);
            if let (Some(left), Some(right)) = (active_copy, archived_copy) {
                storage::equal(left, right)?;
            }
            let path = active_copy
                .or(archived_copy)
                .ok_or_else(|| invalid_data("audit segment missing from inventory"))?;
            let file = storage::read_file(path)?;
            let len = file.metadata()?.len();
            let mut reader = HashReader(file, Sha256::new());
            let previous = history.head;
            let key = history.key;
            history.read_records(
                &mut reader,
                &store.keys,
                anchor,
                Some(pin),
                ScanMode::Sealed,
            )?;
            if history.head.sequence != end || history.seal_ms.is_none() {
                return Err(invalid_data("invalid delivery source segment seal"));
            }
            segments.insert(
                end,
                Segment {
                    head: history.head,
                    previous,
                    key,
                    path: path.clone(),
                    digest: reader.1.finalize().into(),
                    len,
                },
            );
        }
        if history.head.sequence < anchor.sequence {
            // A completed rotation can land between reading the checkpoint and
            // listing seals. Its immutable file may now contain the sampled
            // checkpoint, but its newer seal cannot be queued this cycle.
            let file = if let Some(path) =
                newer.and_then(|end| local.get(&end).or_else(|| archive.get(&end)))
            {
                storage::read_file(path)?
            } else {
                open_active(store)?
            };
            history.read_records(file, &store.keys, anchor, Some(pin), ScanMode::ActivePrefix)?;
        }
        history.require_head(anchor)?;
        history.require_pin()?;
        Ok(Self { anchor, segments })
    }
}

fn open_active(store: &Store) -> io::Result<File> {
    let path = store.local.active();
    // std's Windows read handles share read, write and delete access. No writer
    // lock is taken and only the checkpoint-bounded prefix is consumed.
    storage::read_file(&path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => invalid_data("anchored audit prefix is missing"),
        _ => error,
    })
}

pub(super) struct HashReader<R>(pub R, pub Sha256);

impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.0.read(buffer)?;
        self.1.update(&buffer[..count]);
        Ok(count)
    }
}

pub(super) fn verify_copy(mut file: impl Read, segment: &Segment) -> io::Result<()> {
    let mut reader = HashReader(
        (&mut file).take(segment.len.saturating_add(1)),
        Sha256::new(),
    );
    let len = io::copy(&mut reader, &mut io::sink())?;
    let digest: [u8; 32] = reader.1.finalize().into();
    if len != segment.len || digest != segment.digest {
        return Err(invalid_data("audit delivery copies disagree"));
    }
    Ok(())
}
