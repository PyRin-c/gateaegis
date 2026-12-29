use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

use tokio::sync::Semaphore;

use super::*;

const MAX_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STORAGE_ADMISSIONS: usize = 32;
const STORAGE_WAIT: Duration = Duration::from_millis(40);
const SETTLEMENT_RETRIES: usize = 20;
const SETTLEMENT_RETRY_DELAY: Duration = Duration::from_millis(25);

pub(super) struct SharedLedger {
    path: PathBuf,
    lock_path: PathBuf,
    staging_path: PathBuf,
    work: Arc<Semaphore>,
    admissions: Semaphore,
    reservations: Arc<Semaphore>,
    snapshot: Mutex<Option<Snapshot>>,
    failures: AtomicU64,
}

impl SharedLedger {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            lock_path: with_suffix(&path, ".lock"),
            staging_path: with_suffix(&path, ".tmp"),
            path,
            work: Arc::new(Semaphore::new(1)),
            admissions: Semaphore::new(MAX_STORAGE_ADMISSIONS),
            reservations: Arc::new(Semaphore::new(MAX_RESERVATIONS)),
            snapshot: Mutex::new(None),
            failures: AtomicU64::new(0),
        }
    }

    pub(super) async fn reserve(
        self: &Arc<Self>,
        tenant: String,
        budget: Budget,
        predicted: Usage,
        ttl: Duration,
    ) -> Result<Reservation, StatusCode> {
        let ttl_ms = u64::try_from(ttl.as_millis())
            .map_err(|_| UNAVAILABLE)?
            .max(1);
        let admission = self.admissions.try_acquire().map_err(|_| UNAVAILABLE)?;
        let shared = Arc::clone(self);
        let reservation = Arc::clone(&self.reservations)
            .try_acquire_owned()
            .map_err(|_| UNAVAILABLE)?;
        let work = tokio::time::timeout(STORAGE_WAIT, Arc::clone(&self.work).acquire_owned())
            .await
            .map_err(|_| UNAVAILABLE)?
            .map_err(|_| UNAVAILABLE)?;
        drop(admission);
        let runtime = Handle::current();
        tokio::task::spawn_blocking(move || {
            let _work = work;
            let id = shared.transact(|state, now| {
                state.reserve(now, &tenant, &budget, &predicted, Some(ttl_ms))
            })?;
            // Return the guard from the blocking task so aborting the await also disposes of the lease.
            Ok(Reservation::new(ReservationBackend::Shared {
                ledger: shared,
                key: ReservationKey { tenant, id },
                permit: reservation,
                runtime,
            }))
        })
        .await
        .map_err(|_| UNAVAILABLE)?
    }

    pub(super) fn settle(
        self: &Arc<Self>,
        key: ReservationKey,
        settlement: Settlement,
        permit: OwnedSemaphorePermit,
        runtime: &Handle,
    ) {
        let shared = Arc::clone(self);
        runtime.spawn(async move {
            let _permit = permit;
            let change = Arc::new((key, settlement));
            for _ in 0..SETTLEMENT_RETRIES {
                let Ok(work) = Arc::clone(&shared.work).acquire_owned().await else {
                    return;
                };
                let store = Arc::clone(&shared);
                let change = Arc::clone(&change);
                if tokio::task::spawn_blocking(move || {
                    let _work = work;
                    store.transact(|state, now| {
                        state.settle(now, &change.0, &change.1, true);
                        Ok(())
                    })
                })
                .await
                .is_ok_and(|result| result.is_ok())
                {
                    return;
                }
                tokio::time::sleep(SETTLEMENT_RETRY_DELAY).await;
            }
            // The persisted lease preserves the hold and records estimated usage when it expires.
        });
    }

    pub(super) fn metrics(self: &Arc<Self>, out: &mut String) -> Option<Snapshot> {
        let snapshot = *self.snapshot.lock().ok()?;
        let now = now_millis().unwrap_or_default();
        if snapshot.is_none_or(|snap| now.saturating_sub(snap.observed_at_ms) >= MILLIS_PER_SECOND)
            && let Ok(runtime) = Handle::try_current()
            && let Ok(permit) = Arc::clone(&self.work).try_acquire_owned()
        {
            let shared = Arc::clone(self);
            runtime.spawn_blocking(move || {
                let _permit = permit;
                if let Ok((_lock, mut state)) = shared.load() {
                    state.advance(now, true);
                    shared.update_snapshot(&state);
                }
            });
        }
        let failures = self.failures.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_quota_storage_failures_total counter\ngateaegis_inference_quota_storage_failures_total {failures}"
        );
        snapshot
    }

    fn transact<T>(
        &self,
        apply: impl FnOnce(&mut State, u64) -> Result<T, StatusCode>,
    ) -> Result<T, StatusCode> {
        let (mut lock, mut state) = self.load().map_err(|_| self.storage_failure())?;
        let result = apply(&mut state, now_millis()?);
        if result.is_ok() {
            self.save(&mut lock, &state)
                .map_err(|_| self.storage_failure())?;
        }
        self.update_snapshot(&state);
        result
    }

    fn update_snapshot(&self, state: &State) {
        if let Ok(mut snapshot) = self.snapshot.lock() {
            *snapshot = Some(state.snapshot());
        }
    }

    fn storage_failure(&self) -> StatusCode {
        self.failures.fetch_add(1, Ordering::Relaxed);
        UNAVAILABLE
    }

    fn load(&self) -> io::Result<(File, State)> {
        let mut options = private_file_options();
        let mut lock = options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock_path)?;
        fs2::FileExt::try_lock_exclusive(&lock)?;
        let initialized = match lock.metadata()?.len() {
            0 => false,
            1 => {
                let mut version = [0];
                lock.read_exact(&mut version)?;
                if version != [1] {
                    return Err(invalid_snapshot());
                }
                true
            }
            _ => return Err(invalid_snapshot()),
        };
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound && !initialized => {
                return Ok((lock, State::default()));
            }
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_SNAPSHOT_BYTES {
            return Err(invalid_snapshot());
        }
        let mut bytes = Vec::new();
        file.take(MAX_SNAPSHOT_BYTES + 1).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SNAPSHOT_BYTES {
            return Err(invalid_snapshot());
        }
        let mut state: State = serde_json::from_slice(&bytes)?;
        state.active = state
            .tenants
            .values()
            .map(|tenant| tenant.pending.len())
            .sum();
        if state.tenants.len() > MAX_TENANTS || state.active > MAX_RESERVATIONS {
            return Err(invalid_snapshot());
        }
        Ok((lock, state))
    }

    fn save(&self, lock: &mut File, state: &State) -> io::Result<()> {
        let bytes = serde_json::to_vec(state)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SNAPSHOT_BYTES {
            return Err(invalid_snapshot());
        }
        // The sidecar lock is held across the complete replace operation, including staging cleanup.
        if let Err(error) = fs::remove_file(&self.staging_path)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
        let mut file = private_file_options()
            .write(true)
            .create_new(true)
            .open(&self.staging_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&self.staging_path, &self.path)?;
        #[cfg(unix)]
        sync_parent(&self.path)?;
        if lock.metadata()?.len() == 0 {
            lock.write_all(&[1])?;
            lock.sync_all()?;
        }
        Ok(())
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = OsString::from(path);
    value.push(suffix);
    PathBuf::from(value)
}

fn private_file_options() -> OpenOptions {
    let options = OpenOptions::new();
    #[cfg(unix)]
    let options = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut options = options;
        options.mode(0o600);
        options
    };
    options
}

fn invalid_snapshot() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid inference ledger snapshot",
    )
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)?.sync_all()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "gateaegis-inference-quota-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            ));
            fs::create_dir(&path).expect("test directory");
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("quota.json"));
            let _ = fs::remove_file(self.0.join("quota.json.lock"));
            let _ = fs::remove_file(self.0.join("quota.json.tmp"));
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn shared_quota_lock_contention_preserves_state_and_missing_snapshot_fails_closed() {
        let dir = TestDirectory::new();
        let path = dir.0.join("quota.json");
        let first = SharedLedger::new(path.clone());
        let second = SharedLedger::new(path.clone());
        let budget = Budget {
            max_concurrent: 1,
            tokens_per_minute: 100,
            ..Budget::default()
        };
        let usage = Usage {
            input_tokens: 5,
            output_tokens: 15,
        };
        first
            .transact(|state, now| state.reserve(now, "tenant", &budget, &usage, Some(60_000)))
            .expect("persist lease");
        let (lock, previous) = first.load().expect("lock held by first client");
        assert_eq!(previous.snapshot().active, 1);
        assert!(matches!(second.transact(|_, _| Ok(())), Err(UNAVAILABLE)));
        drop(lock);
        assert_eq!(
            second.transact(|state, now| state.reserve(
                now,
                "tenant",
                &budget,
                &usage,
                Some(60_000)
            )),
            Err(OVER_BUDGET)
        );
        fs::remove_file(path).expect("simulate disappearing snapshot");
        assert!(matches!(second.transact(|_, _| Ok(())), Err(UNAVAILABLE)));
    }

    #[test]
    fn expired_shared_reservation_releases_slot_and_preserves_large_charge() {
        let dir = TestDirectory::new();
        let path = dir.0.join("quota.json");
        let first = SharedLedger::new(path.clone());
        let (mut lock, mut state) = first.load().expect("new store");
        let now = 12_000;
        let budget = Budget {
            max_concurrent: 1,
            input_cost_per_token: u64::MAX,
            ..Budget::default()
        };
        let usage = Usage {
            input_tokens: 2,
            output_tokens: 0,
        };
        state
            .reserve(now, "tenant", &budget, &usage, Some(1))
            .expect("first lease");
        first.save(&mut lock, &state).expect("persist lease");
        drop(lock);
        let restarted = SharedLedger::new(path);
        let (mut lock, mut loaded) = restarted.load().expect("recover lease");
        assert_eq!(loaded.snapshot().active, 1);
        loaded.advance(now + 1, true);
        assert_eq!(loaded.snapshot().active, 0);
        assert_eq!(loaded.snapshot().unconfirmed.cost, u128::from(u64::MAX) * 2);
        assert!(
            loaded
                .reserve(now + 1, "tenant", &budget, &usage, Some(1))
                .is_ok()
        );
        restarted
            .save(&mut lock, &loaded)
            .expect("persist reconciled state");
        drop(lock);
        assert_eq!(
            restarted
                .load()
                .expect("read large cost from JSON")
                .1
                .snapshot()
                .unconfirmed
                .cost,
            u128::from(u64::MAX) * 2
        );
    }
}
