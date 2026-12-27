//! Shared, operator-owned purge directory. Only invalidations are replicated.

use super::{Deserialize, Digest, Error, Mutex, PathBuf, PurgeMode, Serialize, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

const MAX_BYTES: usize = 64 * 1024;

/// The latest durable purge record. A generation gap means a process missed one or more records;
/// readers then perform a bounded full invalidation before applying the latest record.
#[derive(Debug, Deserialize, Serialize)]
struct DurablePurgeHead {
    cache_id: String,
    generation: u64,
    mode: PurgeMode,
    target: String,
}

/// Filesystem-backed purge propagation. A single bounded head file keeps the data-plane poll O(1).
/// Writers serialize head updates with a filesystem lock, fsync a private file, and atomically
/// rename it. If a reader observes a generation gap, full invalidation closes the missed-event
/// window without retaining an unbounded in-memory event set or scanning an unbounded directory.
pub(super) struct DurablePurgeBus {
    cache_id: String,
    head_path: PathBuf,
    lock_path: PathBuf,
    last_generation: Mutex<u64>,
}

impl DurablePurgeBus {
    pub(super) fn new(dir: &std::path::Path, cache_id: String) -> Result<Self, Error> {
        if !dir.is_absolute() {
            return Err(Error::ConfigValidation(format!(
                "distributed_purge_dir '{}' must be absolute",
                dir.display()
            )));
        }
        let metadata = std::fs::symlink_metadata(dir).map_err(|source| Error::Io {
            context: format!("checking distributed purge directory '{}'", dir.display()),
            source,
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::ConfigValidation(format!(
                "distributed_purge_dir '{}' must be an existing non-symlink directory",
                dir.display()
            )));
        }
        let mut digest = String::with_capacity(64);
        for byte in Sha256::digest(cache_id.as_bytes()) {
            use core::fmt::Write as _;
            let _ = write!(digest, "{byte:02x}");
        }
        Ok(Self {
            cache_id,
            head_path: dir.join(format!("purge-head-{digest}.json")),
            lock_path: dir.join(format!("purge-lock-{digest}")),
            last_generation: Mutex::new(0),
        })
    }

    fn read(&self) -> Result<Option<DurablePurgeHead>, Error> {
        let invalid = || Error::ConfigValidation("invalid distributed purge head".into());
        let metadata = match std::fs::symlink_metadata(&self.head_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_error(err)),
        };
        if !metadata.is_file() || metadata.len() > MAX_BYTES as u64 {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        File::open(&self.head_path)
            .map_err(io_error)?
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        let head: DurablePurgeHead = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if head.cache_id != self.cache_id || head.generation == 0 || bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        Ok(Some(head))
    }

    pub(super) fn publish(&self, mode: &PurgeMode, target: &str) -> Result<(), Error> {
        // Never break a live writer's lock by age. Closing the file releases it on crash.
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&self.lock_path)
            .map_err(io_error)?;
        retry_io(|| fs2::FileExt::try_lock_exclusive(&lock)).map_err(io_error)?;
        let generation = self
            .read()?
            .map_or(0, |head| head.generation)
            .checked_add(1)
            .ok_or_else(|| Error::ConfigValidation("purge generation exhausted".into()))?;
        let bytes = serde_json::to_vec(&DurablePurgeHead {
            cache_id: self.cache_id.clone(),
            generation,
            mode: mode.clone(),
            target: target.to_owned(),
        })
        .map_err(|err| Error::ConfigValidation(format!("serializing purge event: {err}")))?;
        if bytes.len() > MAX_BYTES {
            return Err(Error::ConfigValidation(
                "serialized purge event exceeds 64 KiB".into(),
            ));
        }
        let mut random = [0; 16];
        gateaegis_tls::fill_os_random(&mut random)?;
        let temp = self
            .head_path
            .with_extension(format!("tmp-{:032x}", u128::from_le_bytes(random)));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(io_error)?;
        let written = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(err) =
            written.and_then(|()| retry_io(|| std::fs::rename(&temp, &self.head_path)))
        {
            let _ = std::fs::remove_file(&temp);
            return Err(io_error(err));
        }
        #[cfg(unix)]
        File::open(
            self.head_path
                .parent()
                .ok_or_else(|| Error::ConfigValidation("missing purge directory".into()))?,
        )
        .and_then(|d| d.sync_all())
        .map_err(io_error)?;
        // Poll our own event too. Advancing the cursor here could skip another
        // writer's intervening event, or expose an entry before local eviction.
        Ok(())
    }

    pub(super) fn poll(
        &self,
        apply: impl FnOnce(&PurgeMode, &str) -> usize,
    ) -> Result<usize, Error> {
        let mut last = self
            .last_generation
            .lock()
            .map_err(|_| Error::ConfigValidation("purge cursor unavailable".into()))?;
        let Some(head) = self.read()? else {
            if *last != 0 {
                return Err(Error::ConfigValidation(
                    "distributed purge head disappeared".into(),
                ));
            }
            return Ok(0);
        };
        if head.generation < *last {
            return Err(Error::ConfigValidation(
                "distributed purge generation regressed".into(),
            ));
        }
        if head.generation == *last {
            return Ok(0);
        }
        let count = if head.generation - *last > 1 {
            apply(&PurgeMode::Prefix, "")
        } else {
            apply(&head.mode, &head.target)
        };
        *last = head.generation;
        Ok(count)
    }
}

fn retry_io(mut operation: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    for _ in 0..40 {
        match operation() {
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::PermissionDenied
                    || err.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            result => return result,
        }
    }
    operation()
}

fn io_error(source: std::io::Error) -> Error {
    Error::Io {
        context: "accessing distributed cache purge state".into(),
        source,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parallel_writers_and_restarts_detect_gaps_and_corruption() {
        let dir =
            std::env::temp_dir().join(format!("gateaegis-parallel-purge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("directory");
        let create = || DurablePurgeBus::new(&dir, "one".into()).expect("bus");
        std::thread::scope(|scope| {
            for n in 0..4 {
                let bus = create();
                scope.spawn(move || {
                    bus.publish(&PurgeMode::Tag, &format!("r{n}"))
                        .expect("publish");
                });
            }
        });
        let observer = create();
        assert_eq!(
            observer
                .read()
                .expect("read")
                .expect("published")
                .generation,
            4
        );
        assert_eq!(
            observer
                .poll(|mode, key| {
                    assert!(matches!(mode, PurgeMode::Prefix));
                    assert_eq!(key, "");
                    2
                })
                .expect("gap"),
            2
        );
        assert_eq!(observer.poll(|_, _| unreachable!()).expect("idle"), 0);
        let other = DurablePurgeBus::new(&dir, "two".into()).expect("isolated");
        assert!(other.read().expect("read").is_none());
        create()
            .publish(&PurgeMode::Exact, "example/a")
            .expect("next");
        observer
            .poll(|mode, key| {
                assert!(matches!(mode, PurgeMode::Exact));
                assert_eq!(key, "example/a");
                1
            })
            .expect("single");
        std::fs::write(&observer.head_path, b"{").expect("corrupt head");
        assert!(observer.poll(|_, _| unreachable!()).is_err());
        assert!(observer.publish(&PurgeMode::Tag, "unused").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
