//! Shared, operator-owned purge directory. Only invalidations are replicated.

use super::{Deserialize, Digest, Error, Mutex, PathBuf, PurgeMode, Serialize, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

const MAX_BYTES: usize = 64 * 1024;

/// Guard evaluated on each receiving node against its own local `StaticFiles` mount so
/// `try_files` internal redirects invalidate peer nodes even when static asset deployments differ
/// across nodes, while preserving cache HITs whenever both nodes share identical routing rules
/// and serve the static file directly.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct TryFilesPurgeGuard {
    pub(crate) route_id: String,
    pub(crate) forwarded_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) query: Option<String>,
    /// Normalized internal redirect path followed by the publisher at this `try_files` hop.
    pub(crate) expected_redirect_path: String,
    /// Query string followed by the publisher at this `try_files` hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_redirect_query: Option<String>,
}

/// A single purge operation in an automatic invalidation batch, optionally carrying the
/// publisher's whole-table routing fingerprint and `try_files` guards evaluated locally on each
/// receiving node.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct BatchPurgeOp {
    pub(crate) mode: PurgeMode,
    pub(crate) target: String,
    /// Whole-table routing & cache-key fingerprint of the publishing snapshot (excluding local
    /// static `root` paths and upstream endpoints). Evaluated on each receiver BEFORE any
    /// `try_files` disk check so routing, priority, rewrite, `strip_prefix`, or `key_template`
    /// drift escalates immediately to origin-scope eviction (`{origin}/` and `{origin}|`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) routing_fingerprint: Option<String>,
    /// When `true`, evicts ONLY when a receiver's live routing-table fingerprint differs from
    /// `routing_fingerprint` (skipping with zero evictions on matching-config peers).
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub(crate) only_on_routing_mismatch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) try_files_guards: Vec<TryFilesPurgeGuard>,
}

impl BatchPurgeOp {
    pub(crate) fn unconditional(mode: PurgeMode, target: String) -> Self {
        Self {
            mode,
            target,
            routing_fingerprint: None,
            only_on_routing_mismatch: false,
            try_files_guards: Vec::new(),
        }
    }

    pub(crate) fn with_checks(
        mode: PurgeMode,
        target: String,
        routing_fingerprint: Option<String>,
        try_files_guards: Vec<TryFilesPurgeGuard>,
    ) -> Self {
        Self {
            mode,
            target,
            routing_fingerprint,
            only_on_routing_mismatch: false,
            try_files_guards,
        }
    }

    pub(crate) fn drift_check_only(origin_prefix: String, routing_fingerprint: String) -> Self {
        Self {
            mode: PurgeMode::Prefix,
            target: origin_prefix,
            routing_fingerprint: Some(routing_fingerprint),
            only_on_routing_mismatch: true,
            try_files_guards: Vec::new(),
        }
    }

    pub(crate) fn has_receiver_checks(&self) -> bool {
        self.routing_fingerprint.is_some()
            || self.only_on_routing_mismatch
            || !self.try_files_guards.is_empty()
    }
}

/// Deduplicates [`BatchPurgeOp`] items strictly by full equality (`mode`, `target`,
/// `routing_fingerprint`, `only_on_routing_mismatch`, `try_files_guards`).
pub(crate) fn dedup_batch_ops(ops: &[BatchPurgeOp]) -> Vec<BatchPurgeOp> {
    let mut deduped: Vec<BatchPurgeOp> = Vec::with_capacity(ops.len());
    for op in ops {
        if !deduped.contains(op) {
            deduped.push(op.clone());
        }
    }
    deduped
}

/// Entry in a multi-generation drift-check-only history, tagged with the most recent generation
/// at which that exact drift-check operation was emitted so readers only replay operations
/// strictly newer than their cursor.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
struct DriftHistoryEntry {
    op: BatchPurgeOp,
    last_seen_generation: u64,
}

/// The latest durable purge record. A generation gap means a process missed one or more records;
/// readers then perform a bounded full invalidation before applying the latest record, unless:
/// - `covers_from_generation` + `cumulative_ops` provides an exact 2-generation contiguous replay
///   of the immediately preceding generation (e.g. a `response_filter` follow-up after upstream
///   commit, or 2 consecutive drift-check-only records — interoperable with older 2-generation
///   readers and writers), OR
/// - `drift_history_from_generation` + `drift_history_ops` provides an integrity-verified
///   multi-generation replay of a contiguous pure drift-check-only run (an optional extension
///   ignored by older readers and writers so mixed-version clusters remain fully operable).
#[derive(Debug, Deserialize, Serialize)]
struct DurablePurgeHead {
    cache_id: String,
    generation: u64,
    mode: PurgeMode,
    target: String,
    /// When non-empty, holds the complete exact list of purge operations for this generation.
    /// `mode`/`target` carries a conservative fallback (`PurgeMode::Prefix`, `""`) so older
    /// readers that ignore unknown fields (and may store non-default listener ports under a
    /// different key authority) fail closed by flushing the cache rather than missing updates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    batch_ops: Vec<BatchPurgeOp>,
    /// Strictly 2-generation contiguous replay start (`G == generation - 1`): indicates no
    /// intervening writer published between `G` and `generation` and `cumulative_ops` holds the
    /// complete deduplicated set of operations for `G..=generation`. Readers at `last == G - 1`
    /// replay `cumulative_ops` without triggering a full-cache flush.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    covers_from_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cumulative_ops: Vec<BatchPurgeOp>,
    /// SHA-256 integrity digest binding `(cache_id, generation, covers_from_generation,
    /// batch_ops, cumulative_ops)` whenever a 2-generation cumulative record is published, so
    /// partial corruption dropping either prior- or current-generation entries is rejected
    /// before advancing the reader cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cumulative_integrity: Option<String>,
    /// Optional multi-generation contiguous pure drift-check-only run start (`1 <= g < generation`).
    /// Kept separate from `covers_from_generation` so older builds enforcing the 2-generation
    /// contract can still read, poll, and publish to the shared head without error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    drift_history_from_generation: Option<u64>,
    /// Deduplicated drift-check-only operations observed across
    /// `drift_history_from_generation..=generation`, each tagged with `last_seen_generation` so
    /// readers skip operations already consumed at or before their cursor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    drift_history_ops: Vec<DriftHistoryEntry>,
    /// SHA-256 integrity digest binding `(cache_id, generation, drift_history_from_generation,
    /// batch_ops, drift_history_ops)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    drift_history_integrity: Option<String>,
}

/// Filesystem-backed purge propagation. A single bounded head file keeps the data-plane poll O(1).
/// Writers serialize head updates with a filesystem lock, fsync a private file, and atomically
/// rename it. If a reader observes a generation gap not covered by an integrity-verified
/// cumulative or drift-history replay range, full invalidation closes the missed-event window
/// without retaining an unbounded in-memory event set or scanning an unbounded directory.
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
        if head
            .batch_ops
            .iter()
            .chain(head.cumulative_ops.iter())
            .any(|op| op.only_on_routing_mismatch && op.routing_fingerprint.is_none())
        {
            return Err(invalid());
        }
        // Validate 2-generation cumulative invariants strictly (preserving exact compatibility
        // with older readers and writers): valid ONLY when `generation >= 2`,
        // `covers_from_generation == Some(generation - 1)`, both `batch_ops` and `cumulative_ops`
        // are non-empty, `cumulative_ops` covers every op in `batch_ops`, AND
        // `cumulative_integrity` matches the canonical SHA-256 digest.
        if head.covers_from_generation.is_some()
            || !head.cumulative_ops.is_empty()
            || head.cumulative_integrity.is_some()
        {
            if head.generation < 2
                || head.covers_from_generation != Some(head.generation - 1)
                || head.cumulative_ops.is_empty()
                || head.batch_ops.is_empty()
                || !cumulative_covers_batch(&head.cumulative_ops, &head.batch_ops)
            {
                return Err(invalid());
            }
            let expected_integrity = compute_cumulative_integrity(
                &head.cache_id,
                head.generation,
                head.generation - 1,
                &head.batch_ops,
                &head.cumulative_ops,
            )?;
            if head.cumulative_integrity.as_deref() != Some(expected_integrity.as_str()) {
                return Err(invalid());
            }
        }
        // Validate optional multi-generation pure drift-check-only history extension strictly.
        validate_drift_history(&head)?;
        Ok(Some(head))
    }

    /// Publishes an explicit operator/admin purge using the exact legacy single-op wire format
    /// (without `batch_ops`), strictly enforcing the 64 KiB serialized limit.
    pub(super) fn publish(&self, mode: &PurgeMode, target: &str) -> Result<(), Error> {
        let op = BatchPurgeOp::unconditional(mode.clone(), target.to_owned());
        self.publish_ops_internal(&[op], false, None).map(|_| ())
    }

    /// Publishes a batch of automatic invalidation operations as a single durable generation and
    /// returns the published generation number.
    ///
    /// - Legacy top-level `mode`/`target` is always set to `(PurgeMode::Prefix, "")` while the
    ///   exact operations live in `batch_ops`, so older readers that store omitted-port non-default
    ///   listener keys fail closed safely instead of missing single-op or oversized updates.
    /// - When `followup` supplies `(prev_gen, prev_ops)` and no other writer published since
    ///   `prev_gen`, attaches `covers_from_generation = Some(prev_gen)` and `cumulative_ops` so
    ///   peer nodes that have not yet polled `prev_gen` replay both batches without a full flush.
    /// - If the serialized record exceeds `MAX_BYTES` (`64 KiB`), atomically downgrades to a
    ///   compact shared origin-boundary `Prefix` inside `batch_ops` (or `""` full flush).
    pub(super) fn publish_batch_with_fallback(
        &self,
        ops: &[BatchPurgeOp],
        followup: Option<(u64, &[BatchPurgeOp])>,
    ) -> Result<u64, Error> {
        self.publish_ops_internal(ops, true, followup)
    }

    #[allow(clippy::too_many_lines)]
    fn publish_ops_internal(
        &self,
        ops: &[BatchPurgeOp],
        allow_oversize_fallback: bool,
        followup: Option<(u64, &[BatchPurgeOp])>,
    ) -> Result<u64, Error> {
        let deduped = dedup_batch_ops(ops);
        if deduped.is_empty() {
            return Ok(0);
        }

        // Never break a live writer's lock by age. Closing the file releases it on crash.
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&self.lock_path)
            .map_err(io_error)?;
        retry_io(|| fs2::FileExt::try_lock_exclusive(&lock)).map_err(io_error)?;
        let prev_head = self.read()?;
        let cur_gen = prev_head.as_ref().map_or(0, |head| head.generation);
        let generation = cur_gen
            .checked_add(1)
            .ok_or_else(|| Error::ConfigValidation("purge generation exhausted".into()))?;

        let all_deduped_drift_only = deduped.iter().all(|op| op.only_on_routing_mismatch);
        let prev_is_pure_drift = prev_head.as_ref().is_some_and(|prev| {
            !prev.batch_ops.is_empty()
                && prev.batch_ops.iter().all(|op| op.only_on_routing_mismatch)
        });
        let (covers_from_generation, cumulative_ops) = if allow_oversize_fallback
            && let Some((prev_gen, prev_ops)) = followup
            && prev_gen > 0
            && cur_gen == prev_gen
        {
            let mut combined = Vec::with_capacity(prev_ops.len() + deduped.len());
            combined.extend_from_slice(prev_ops);
            combined.extend_from_slice(&deduped);
            (Some(prev_gen), dedup_batch_ops(&combined))
        } else if allow_oversize_fallback
            && all_deduped_drift_only
            && prev_is_pure_drift
            && let Some(prev) = prev_head.as_ref()
        {
            // Keep `covers_from_generation` strictly 2-generation (`cur_gen == generation - 1`)
            // so older builds remain 100% interoperable.
            let mut combined = Vec::with_capacity(prev.batch_ops.len() + deduped.len());
            combined.extend_from_slice(&prev.batch_ops);
            combined.extend_from_slice(&deduped);
            (Some(prev.generation), dedup_batch_ops(&combined))
        } else {
            (None, Vec::new())
        };

        let (drift_history_from_generation, drift_history_ops) = if allow_oversize_fallback
            && all_deduped_drift_only
            && prev_is_pure_drift
            && let Some(prev) = prev_head.as_ref()
        {
            let (d_from, mut entries) = if let Some(prev_d_from) =
                prev.drift_history_from_generation
                && !prev.drift_history_ops.is_empty()
            {
                (prev_d_from, prev.drift_history_ops.clone())
            } else {
                let seed: Vec<DriftHistoryEntry> = prev
                    .batch_ops
                    .iter()
                    .map(|op| DriftHistoryEntry {
                        op: op.clone(),
                        last_seen_generation: prev.generation,
                    })
                    .collect();
                (prev.generation, seed)
            };
            for op in &deduped {
                if let Some(existing) = entries.iter_mut().find(|e| &e.op == op) {
                    existing.last_seen_generation = generation;
                } else {
                    entries.push(DriftHistoryEntry {
                        op: op.clone(),
                        last_seen_generation: generation,
                    });
                }
            }
            (Some(d_from), entries)
        } else {
            (None, Vec::new())
        };

        let (mode, target, batch_ops) = if allow_oversize_fallback {
            // Automatic invalidations always put conservative `Prefix ""` in legacy fields so
            // pre-canonical-authority readers fail closed on single-op, multi-op, and oversized
            // records alike, while current readers execute only `batch_ops`.
            (PurgeMode::Prefix, String::new(), deduped.clone())
        } else {
            // Explicit admin purge keeps exact legacy single-op schema.
            (
                deduped[0].mode.clone(),
                deduped[0].target.clone(),
                Vec::new(),
            )
        };

        let cumulative_integrity = if let Some(from_gen) = covers_from_generation {
            Some(compute_cumulative_integrity(
                &self.cache_id,
                generation,
                from_gen,
                &batch_ops,
                &cumulative_ops,
            )?)
        } else {
            None
        };
        let drift_history_integrity = if let Some(d_from) = drift_history_from_generation {
            Some(compute_drift_history_integrity(
                &self.cache_id,
                generation,
                d_from,
                &batch_ops,
                &drift_history_ops,
            )?)
        } else {
            None
        };

        let mut head = DurablePurgeHead {
            cache_id: self.cache_id.clone(),
            generation,
            mode,
            target,
            batch_ops,
            covers_from_generation,
            cumulative_ops: cumulative_ops.clone(),
            cumulative_integrity,
            drift_history_from_generation,
            drift_history_ops,
            drift_history_integrity,
        };
        let mut bytes = serde_json::to_vec(&head)
            .map_err(|err| Error::ConfigValidation(format!("serializing purge event: {err}")))?;

        if bytes.len() > MAX_BYTES {
            if !allow_oversize_fallback {
                return Err(Error::ConfigValidation(
                    "serialized purge event exceeds 64 KiB".into(),
                ));
            }
            // Step 1: Drop multi-generation drift history first so exact current-generation
            // `batch_ops` and 2-generation `cumulative_ops` remain intact whenever only the
            // accumulated drift history caused the 64 KiB overflow.
            if head.drift_history_from_generation.is_some() {
                head.drift_history_from_generation = None;
                head.drift_history_ops.clear();
                head.drift_history_integrity = None;
                bytes = serde_json::to_vec(&head).map_err(|err| {
                    Error::ConfigValidation(format!(
                        "serializing purge without drift history: {err}"
                    ))
                })?;
            }
            // Step 2: If still > 64 KiB and 2-gen cumulative metadata is present:
            //   - For drift-check coalescing (`followup.is_none()`), drop cumulative metadata so
            //     small current-generation `batch_ops` keeps its exact drift-check semantics.
            //   - For same-request `response_filter` follow-ups (`followup.is_some()`), try
            //     keeping exact `batch_ops` with compact origin-scoped `cumulative_ops` before
            //     downgrading `batch_ops` itself.
            if bytes.len() > MAX_BYTES && head.covers_from_generation.is_some() {
                if followup.is_none() {
                    head.covers_from_generation = None;
                    head.cumulative_ops.clear();
                    head.cumulative_integrity = None;
                    bytes = serde_json::to_vec(&head).map_err(|err| {
                        Error::ConfigValidation(format!(
                            "serializing purge without cumulative metadata: {err}"
                        ))
                    })?;
                } else if let Some(from_gen) = head.covers_from_generation
                    && let Some(cum_fb) = common_origin_fallback_ops(&cumulative_ops)
                    && cumulative_covers_batch(&cum_fb, &head.batch_ops)
                {
                    let integ = compute_cumulative_integrity(
                        &self.cache_id,
                        generation,
                        from_gen,
                        &head.batch_ops,
                        &cum_fb,
                    )?;
                    let candidate = DurablePurgeHead {
                        cache_id: self.cache_id.clone(),
                        generation,
                        mode: PurgeMode::Prefix,
                        target: String::new(),
                        batch_ops: head.batch_ops.clone(),
                        covers_from_generation: Some(from_gen),
                        cumulative_ops: cum_fb,
                        cumulative_integrity: Some(integ),
                        drift_history_from_generation: None,
                        drift_history_ops: Vec::new(),
                        drift_history_integrity: None,
                    };
                    let cand_bytes = serde_json::to_vec(&candidate).map_err(|err| {
                        Error::ConfigValidation(format!(
                            "serializing cumulative-only fallback: {err}"
                        ))
                    })?;
                    if cand_bytes.len() <= MAX_BYTES {
                        bytes = cand_bytes;
                    }
                }
            }
            // Step 3: Current `batch_ops` itself (or required follow-up cumulative batch) still
            // exceeds 64 KiB -> apply compact origin-boundary fallback (and finally full flush).
            if bytes.len() > MAX_BYTES {
                let batch_fb = common_origin_fallback_ops(&deduped);
                let cum_fb = covers_from_generation
                    .and_then(|_| common_origin_fallback_ops(&cumulative_ops));

                let fallback_head = if batch_fb.is_none()
                    && (covers_from_generation.is_none() || cum_fb.is_none())
                {
                    DurablePurgeHead {
                        cache_id: self.cache_id.clone(),
                        generation,
                        mode: PurgeMode::Prefix,
                        target: String::new(),
                        batch_ops: Vec::new(),
                        covers_from_generation: None,
                        cumulative_ops: Vec::new(),
                        cumulative_integrity: None,
                        drift_history_from_generation: None,
                        drift_history_ops: Vec::new(),
                        drift_history_integrity: None,
                    }
                } else {
                    let fb_batch_ops = batch_fb.unwrap_or_else(|| {
                        vec![BatchPurgeOp::unconditional(
                            PurgeMode::Prefix,
                            String::new(),
                        )]
                    });
                    let (fb_covers, fb_cum_ops, fb_integrity) =
                        if let Some(from_gen) = covers_from_generation {
                            let cum_ops = cum_fb.unwrap_or_else(|| {
                                vec![BatchPurgeOp::unconditional(
                                    PurgeMode::Prefix,
                                    String::new(),
                                )]
                            });
                            let integ = compute_cumulative_integrity(
                                &self.cache_id,
                                generation,
                                from_gen,
                                &fb_batch_ops,
                                &cum_ops,
                            )?;
                            (Some(from_gen), cum_ops, Some(integ))
                        } else {
                            (None, Vec::new(), None)
                        };
                    DurablePurgeHead {
                        cache_id: self.cache_id.clone(),
                        generation,
                        mode: PurgeMode::Prefix,
                        target: String::new(),
                        batch_ops: fb_batch_ops,
                        covers_from_generation: fb_covers,
                        cumulative_ops: fb_cum_ops,
                        cumulative_integrity: fb_integrity,
                        drift_history_from_generation: None,
                        drift_history_ops: Vec::new(),
                        drift_history_integrity: None,
                    }
                };

                bytes = serde_json::to_vec(&fallback_head).map_err(|err| {
                    Error::ConfigValidation(format!("serializing purge fallback: {err}"))
                })?;
                if bytes.len() > MAX_BYTES {
                    bytes = serde_json::to_vec(&DurablePurgeHead {
                        cache_id: self.cache_id.clone(),
                        generation,
                        mode: PurgeMode::Prefix,
                        target: String::new(),
                        batch_ops: Vec::new(),
                        covers_from_generation: None,
                        cumulative_ops: Vec::new(),
                        cumulative_integrity: None,
                        drift_history_from_generation: None,
                        drift_history_ops: Vec::new(),
                        drift_history_integrity: None,
                    })
                    .map_err(|err| {
                        Error::ConfigValidation(format!("serializing full purge fallback: {err}"))
                    })?;
                    if bytes.len() > MAX_BYTES {
                        return Err(Error::ConfigValidation(
                            "serialized purge event exceeds 64 KiB".into(),
                        ));
                    }
                }
            }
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
        Ok(generation)
    }

    pub(super) fn poll(
        &self,
        mut apply: impl FnMut(&BatchPurgeOp) -> usize,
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
        let delta = head.generation - *last;
        let count = if delta > 1 {
            if let Some(d_from) = head.drift_history_from_generation
                && d_from <= (*last).saturating_add(1)
                && !head.drift_history_ops.is_empty()
            {
                let mut total = 0usize;
                for entry in &head.drift_history_ops {
                    if entry.last_seen_generation > *last {
                        total = total.saturating_add(apply(&entry.op));
                    }
                }
                total
            } else if delta == 2
                && head.covers_from_generation == Some(head.generation - 1)
                && (*last).checked_add(1) == head.covers_from_generation
                && !head.cumulative_ops.is_empty()
            {
                let mut total = 0usize;
                for op in &head.cumulative_ops {
                    total = total.saturating_add(apply(op));
                }
                total
            } else {
                apply(&BatchPurgeOp::unconditional(
                    PurgeMode::Prefix,
                    String::new(),
                ))
            }
        } else if !head.batch_ops.is_empty() {
            let mut total = 0usize;
            for op in &head.batch_ops {
                total = total.saturating_add(apply(op));
            }
            total
        } else {
            apply(&BatchPurgeOp::unconditional(head.mode, head.target))
        };
        *last = head.generation;
        Ok(count)
    }
}

/// Extracts `(origin_without_boundary, boundary_char)` (e.g. `("http://inv.example", '/')`)
/// from a canonical cache key or origin-scoped prefix.
fn split_origin_boundary(target: &str) -> Option<(&str, char)> {
    let sep = target.find("://")?;
    let after_scheme = &target[sep + 3..];
    let boundary_rel = after_scheme.find(['/', '|'])?;
    let boundary_idx = sep + 3 + boundary_rel;
    let boundary = target.as_bytes()[boundary_idx] as char;
    Some((&target[..boundary_idx], boundary))
}

/// Computes compact origin-scoped fallback operations when an automatic batch exceeds `MAX_BYTES`.
///
/// - If every op is `Exact` or `Prefix` and shares the exact same `{scheme}://{authority}` origin:
///   - When ANY op carries receiver-side guards/route checks OR ops mix standard (`/`) and custom
///     (`|`) boundaries, emits BOTH `{origin}/` and `{origin}|` prefixes so receiver-side key
///     format or fallback differences never retain stale entries (while isolating sibling ports
///     and hosts).
///   - Otherwise (all ops are unguarded, unchecked, and share one boundary), emits the single
///     shared `{origin}{boundary}` prefix.
/// - Returns `None` when origins differ or cannot be bounded (caller falls back to `Prefix ""`).
fn common_origin_fallback_ops(ops: &[BatchPurgeOp]) -> Option<Vec<BatchPurgeOp>> {
    const MAX_FALLBACK_PREFIX_BYTES: usize = 4096;
    let mut shared_origin: Option<&str> = None;
    let mut shared_boundary: Option<char> = None;
    let mut mixed_boundaries = false;
    let mut any_checked = false;

    for op in ops {
        if !matches!(op.mode, PurgeMode::Exact | PurgeMode::Prefix) {
            return None;
        }
        if op.has_receiver_checks() {
            any_checked = true;
        }
        let (origin, boundary) = split_origin_boundary(&op.target)?;
        if origin.len() + 1 > MAX_FALLBACK_PREFIX_BYTES {
            return None;
        }
        match shared_origin {
            None => shared_origin = Some(origin),
            Some(prev) if prev == origin => {}
            Some(_) => return None,
        }
        match shared_boundary {
            None => shared_boundary = Some(boundary),
            Some(prev) if prev == boundary => {}
            Some(_) => mixed_boundaries = true,
        }
    }

    let origin = shared_origin?;
    if any_checked || mixed_boundaries {
        Some(vec![
            BatchPurgeOp::unconditional(PurgeMode::Prefix, format!("{origin}/")),
            BatchPurgeOp::unconditional(PurgeMode::Prefix, format!("{origin}|")),
        ])
    } else {
        let boundary = shared_boundary?;
        Some(vec![BatchPurgeOp::unconditional(
            PurgeMode::Prefix,
            format!("{origin}{boundary}"),
        )])
    }
}

fn compute_cumulative_integrity(
    cache_id: &str,
    generation: u64,
    covers_from_generation: u64,
    batch_ops: &[BatchPurgeOp],
    cumulative_ops: &[BatchPurgeOp],
) -> Result<String, Error> {
    let mut hasher = Sha256::new();
    hasher.update(b"gateaegis-cumulative-purge-v1\0");
    hasher.update((cache_id.len() as u64).to_le_bytes());
    hasher.update(cache_id.as_bytes());
    hasher.update(generation.to_le_bytes());
    hasher.update(covers_from_generation.to_le_bytes());
    let batch_json = serde_json::to_vec(batch_ops).map_err(|err| {
        Error::ConfigValidation(format!("serializing batch_ops integrity: {err}"))
    })?;
    let cum_json = serde_json::to_vec(cumulative_ops).map_err(|err| {
        Error::ConfigValidation(format!("serializing cumulative_ops integrity: {err}"))
    })?;
    hasher.update((batch_json.len() as u64).to_le_bytes());
    hasher.update(&batch_json);
    hasher.update((cum_json.len() as u64).to_le_bytes());
    hasher.update(&cum_json);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn validate_drift_history(head: &DurablePurgeHead) -> Result<(), Error> {
    let invalid = || Error::ConfigValidation("invalid distributed purge head".into());
    if head.drift_history_from_generation.is_none()
        && head.drift_history_ops.is_empty()
        && head.drift_history_integrity.is_none()
    {
        return Ok(());
    }
    let Some(d_from) = head.drift_history_from_generation else {
        return Err(invalid());
    };
    if d_from == 0
        || d_from >= head.generation
        || head.batch_ops.is_empty()
        || head.drift_history_ops.is_empty()
        || !head
            .batch_ops
            .iter()
            .all(|op| op.only_on_routing_mismatch && op.routing_fingerprint.is_some())
    {
        return Err(invalid());
    }
    for (i, entry) in head.drift_history_ops.iter().enumerate() {
        if !entry.op.only_on_routing_mismatch
            || entry.op.routing_fingerprint.is_none()
            || entry.last_seen_generation < d_from
            || entry.last_seen_generation > head.generation
        {
            return Err(invalid());
        }
        if head.drift_history_ops[..i]
            .iter()
            .any(|prev| prev.op == entry.op)
        {
            return Err(invalid());
        }
    }
    if !head.batch_ops.iter().all(|op| {
        head.drift_history_ops
            .iter()
            .any(|e| &e.op == op && e.last_seen_generation == head.generation)
    }) {
        return Err(invalid());
    }
    let expected_drift_integrity = compute_drift_history_integrity(
        &head.cache_id,
        head.generation,
        d_from,
        &head.batch_ops,
        &head.drift_history_ops,
    )?;
    if head.drift_history_integrity.as_deref() != Some(expected_drift_integrity.as_str()) {
        return Err(invalid());
    }
    Ok(())
}

fn compute_drift_history_integrity(
    cache_id: &str,
    generation: u64,
    drift_history_from_generation: u64,
    batch_ops: &[BatchPurgeOp],
    drift_history_ops: &[DriftHistoryEntry],
) -> Result<String, Error> {
    let mut hasher = Sha256::new();
    hasher.update(b"gateaegis-drift-history-v1\0");
    hasher.update((cache_id.len() as u64).to_le_bytes());
    hasher.update(cache_id.as_bytes());
    hasher.update(generation.to_le_bytes());
    hasher.update(drift_history_from_generation.to_le_bytes());
    let batch_json = serde_json::to_vec(batch_ops).map_err(|err| {
        Error::ConfigValidation(format!("serializing drift batch_ops integrity: {err}"))
    })?;
    let history_json = serde_json::to_vec(drift_history_ops).map_err(|err| {
        Error::ConfigValidation(format!("serializing drift_history_ops integrity: {err}"))
    })?;
    hasher.update((batch_json.len() as u64).to_le_bytes());
    hasher.update(&batch_json);
    hasher.update((history_json.len() as u64).to_le_bytes());
    hasher.update(&history_json);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Verifies that every operation in `batch_ops` is covered by `cumulative_ops` (either by an
/// exact matching operation, an unconditional full-flush `Prefix ""`, or an unconditional prefix
/// covering the operation's target — requiring both `{origin}/` and `{origin}|` prefixes when the
/// batch operation carries receiver-side guards/route checks).
fn cumulative_covers_batch(cumulative_ops: &[BatchPurgeOp], batch_ops: &[BatchPurgeOp]) -> bool {
    let has_full_flush = cumulative_ops.iter().any(|c| {
        !c.has_receiver_checks() && matches!(c.mode, PurgeMode::Prefix) && c.target.is_empty()
    });
    if has_full_flush {
        return true;
    }
    let covers_prefix_target = |needle: &str| {
        cumulative_ops.iter().any(|c| {
            !c.has_receiver_checks()
                && matches!(c.mode, PurgeMode::Prefix)
                && needle.starts_with(&c.target)
        })
    };
    batch_ops.iter().all(|op| {
        if cumulative_ops.contains(op) {
            return true;
        }
        if !matches!(op.mode, PurgeMode::Exact | PurgeMode::Prefix) {
            return false;
        }
        if op.has_receiver_checks() {
            let Some((origin, _)) = split_origin_boundary(&op.target) else {
                return false;
            };
            let std_pfx = format!("{origin}/");
            let custom_pfx = format!("{origin}|");
            covers_prefix_target(&std_pfx) && covers_prefix_target(&custom_pfx)
        } else {
            covers_prefix_target(&op.target)
        }
    })
}

fn retry_io(mut operation: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    for _ in 0..400 {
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
#[allow(clippy::expect_used, clippy::too_many_lines)]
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
                .poll(|op| {
                    assert!(matches!(op.mode, PurgeMode::Prefix));
                    assert_eq!(op.target, "");
                    2
                })
                .expect("gap"),
            2
        );
        assert_eq!(observer.poll(|_| unreachable!()).expect("idle"), 0);
        let other = DurablePurgeBus::new(&dir, "two".into()).expect("isolated");
        assert!(other.read().expect("read").is_none());
        create()
            .publish(&PurgeMode::Exact, "example/a")
            .expect("next");
        observer
            .poll(|op| {
                assert!(matches!(op.mode, PurgeMode::Exact));
                assert_eq!(op.target, "example/a");
                1
            })
            .expect("single");
        std::fs::write(&observer.head_path, b"{").expect("corrupt head");
        assert!(observer.poll(|_| unreachable!()).is_err());
        assert!(observer.publish(&PurgeMode::Tag, "unused").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn batch_purge_is_backward_safe_and_falls_back_cleanly_over_64kib() {
        /// Mirrors the legacy pre-batch `DurablePurgeHead` wire schema (ignoring unknown fields).
        #[derive(Debug, Serialize, Deserialize)]
        struct LegacyPurgeHead {
            cache_id: String,
            generation: u64,
            mode: PurgeMode,
            target: String,
        }

        let dir = std::env::temp_dir().join(format!(
            "gateaegis-batch-purge-{}-{}",
            std::process::id(),
            super::super::unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let writer = DurablePurgeBus::new(&dir, "c1".into()).expect("writer");
        let reader = DurablePurgeBus::new(&dir, "c1".into()).expect("reader");
        let uncond = |mode: PurgeMode, target: String| BatchPurgeOp::unconditional(mode, target);

        // 1. Explicit admin publish keeps exact legacy schema (no `batch_ops`).
        writer
            .publish(&PurgeMode::Exact, "http://a.test/admin")
            .expect("admin");
        let raw_admin = std::fs::read(&writer.head_path).expect("read admin");
        assert!(!String::from_utf8_lossy(&raw_admin).contains("batch_ops"));
        let leg1: LegacyPurgeHead = serde_json::from_slice(&raw_admin).expect("legacy admin");
        assert_eq!(leg1.cache_id, "c1");
        assert_eq!(leg1.generation, 1);
        assert!(matches!(leg1.mode, PurgeMode::Exact));
        assert_eq!(leg1.target, "http://a.test/admin");
        let mut seen1 = Vec::new();
        reader
            .poll(|op| {
                seen1.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 1");
        assert_eq!(
            seen1,
            vec![(PurgeMode::Exact, "http://a.test/admin".into())]
        );

        // 2. Single-op automatic invalidation: new reader applies exact single key, while legacy
        //    readers (which may store omitted-port non-default listener keys) see conservative
        //    `Prefix ""` full flush so they never retain stale entries.
        let g2 = writer
            .publish_batch_with_fallback(
                &[uncond(PurgeMode::Exact, "http://a.test/one".into())],
                None,
            )
            .expect("single auto");
        assert_eq!(g2, 2);
        let raw_single_auto = std::fs::read(&writer.head_path).expect("read single auto");
        let leg2: LegacyPurgeHead =
            serde_json::from_slice(&raw_single_auto).expect("legacy single auto");
        assert_eq!(leg2.generation, 2);
        assert!(matches!(leg2.mode, PurgeMode::Prefix));
        assert_eq!(leg2.target, "");
        let mut seen2 = Vec::new();
        reader
            .poll(|op| {
                seen2.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 2");
        assert_eq!(seen2, vec![(PurgeMode::Exact, "http://a.test/one".into())]);

        // 3. Multi-op batch: new reader applies exact ops; legacy reader sees conservative
        //    `Prefix ""` full flush.
        let g3 = writer
            .publish_batch_with_fallback(
                &[
                    uncond(PurgeMode::Exact, "http://a.test/publish".into()),
                    uncond(PurgeMode::Exact, "http://a.test/movie".into()),
                ],
                None,
            )
            .expect("multi");
        assert_eq!(g3, 3);
        let raw_multi = std::fs::read(&writer.head_path).expect("read multi");
        let leg3: LegacyPurgeHead = serde_json::from_slice(&raw_multi).expect("legacy multi");
        assert_eq!(leg3.generation, 3);
        assert!(matches!(leg3.mode, PurgeMode::Prefix));
        assert_eq!(leg3.target, "");
        let mut seen3 = Vec::new();
        reader
            .poll(|op| {
                seen3.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 3");
        assert_eq!(
            seen3,
            vec![
                (PurgeMode::Exact, "http://a.test/publish".into()),
                (PurgeMode::Exact, "http://a.test/movie".into()),
            ]
        );

        // 4. Oversized 2x33 KiB batch sharing `http://inv.example|`: new reader gets compact
        //    `Prefix "http://inv.example|"` in `batch_ops`, while legacy reader still sees
        //    `Prefix ""` so non-default listener keys on old nodes are never missed.
        let big_x = "x".repeat(33_000);
        writer
            .publish_batch_with_fallback(
                &[
                    uncond(
                        PurgeMode::Exact,
                        format!("http://inv.example|{big_x}-write"),
                    ),
                    uncond(
                        PurgeMode::Exact,
                        format!("http://inv.example|{big_x}-movie"),
                    ),
                ],
                None,
            )
            .expect("oversize common prefix");
        let raw_over = std::fs::read(&writer.head_path).expect("read oversize");
        let leg4: LegacyPurgeHead = serde_json::from_slice(&raw_over).expect("legacy oversize");
        assert!(matches!(leg4.mode, PurgeMode::Prefix));
        assert_eq!(leg4.target, "");
        let mut seen4 = Vec::new();
        reader
            .poll(|op| {
                seen4.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 4");
        assert_eq!(
            seen4,
            vec![(PurgeMode::Prefix, "http://inv.example|".into())]
        );

        // 5. JSON-escaping expansion (> 64 KiB only after escaping quotes):
        //    (a) Same origin with mixed boundaries (`|` vs `/`) emits BOTH `{origin}/` and `{origin}|`.
        //    (b) Mixed origins (`inv.example` vs `other.example`) fall back cleanly to `Prefix ""`.
        let quotes = "\"".repeat(33_000);
        writer
            .publish_batch_with_fallback(
                &[
                    uncond(PurgeMode::Exact, format!("http://inv.example|{quotes}")),
                    uncond(PurgeMode::Exact, "http://inv.example/other".into()),
                ],
                None,
            )
            .expect("oversize json escape same origin");
        let mut seen_mixed_boundary = Vec::new();
        reader
            .poll(|op| {
                seen_mixed_boundary.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 5a");
        assert_eq!(
            seen_mixed_boundary,
            vec![
                (PurgeMode::Prefix, "http://inv.example/".into()),
                (PurgeMode::Prefix, "http://inv.example|".into()),
            ]
        );

        writer
            .publish_batch_with_fallback(
                &[
                    uncond(PurgeMode::Exact, format!("http://inv.example|{quotes}")),
                    uncond(PurgeMode::Exact, "http://other.example/other".into()),
                ],
                None,
            )
            .expect("oversize mixed origins");
        let mut seen_mixed_origin = Vec::new();
        reader
            .poll(|op| {
                seen_mixed_origin.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 5b");
        assert_eq!(seen_mixed_origin, vec![(PurgeMode::Prefix, String::new())]);

        // 6. Exact 64 KiB boundary: `== MAX_BYTES` preserves exact `batch_ops`; `== MAX_BYTES + 1`
        //    downgrades cleanly to the shared origin boundary prefix inside `batch_ops`.
        let base_a = "http://inv.example/a-";
        let base_b = "http://inv.example/b-";
        let overhead = serde_json::to_vec(&DurablePurgeHead {
            cache_id: "c1".into(),
            generation: 7,
            mode: PurgeMode::Prefix,
            target: String::new(),
            batch_ops: vec![
                uncond(PurgeMode::Exact, base_a.into()),
                uncond(PurgeMode::Exact, base_b.into()),
            ],
            covers_from_generation: None,
            cumulative_ops: Vec::new(),
            cumulative_integrity: None,
            drift_history_from_generation: None,
            drift_history_ops: Vec::new(),
            drift_history_integrity: None,
        })
        .expect("overhead")
        .len();
        let pad_total = MAX_BYTES - overhead;
        let pad_a = pad_total / 2;
        let pad_b = pad_total - pad_a;
        let exact_a = format!("{base_a}{}", "a".repeat(pad_a));
        let exact_b = format!("{base_b}{}", "b".repeat(pad_b));
        writer
            .publish_batch_with_fallback(
                &[
                    uncond(PurgeMode::Exact, exact_a.clone()),
                    uncond(PurgeMode::Exact, exact_b.clone()),
                ],
                None,
            )
            .expect("exact 64 KiB boundary");
        assert_eq!(
            std::fs::read(&writer.head_path)
                .expect("read exact boundary")
                .len(),
            MAX_BYTES
        );
        let mut seen6 = Vec::new();
        reader
            .poll(|op| {
                seen6.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 6");
        assert_eq!(
            seen6,
            vec![
                (PurgeMode::Exact, exact_a.clone()),
                (PurgeMode::Exact, exact_b.clone()),
            ]
        );

        let over_b = format!("{exact_b}z");
        writer
            .publish_batch_with_fallback(
                &[
                    uncond(PurgeMode::Exact, exact_a),
                    uncond(PurgeMode::Exact, over_b),
                ],
                None,
            )
            .expect("64 KiB + 1 boundary");
        let mut seen7 = Vec::new();
        reader
            .poll(|op| {
                seen7.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 7");
        assert_eq!(
            seen7,
            vec![(PurgeMode::Prefix, "http://inv.example/".into())]
        );

        // 7. Single > 64 KiB auto-invalidation key falls back to origin prefix in `batch_ops`
        //    (with legacy `Prefix ""`), whereas explicit admin `publish()` rejects > 64 KiB.
        let huge_single = format!("http://inv.example/{}", "a".repeat(66_000));
        assert!(writer.publish(&PurgeMode::Exact, &huge_single).is_err());
        writer
            .publish_batch_with_fallback(&[uncond(PurgeMode::Exact, huge_single)], None)
            .expect("oversize single auto");
        let mut seen8 = Vec::new();
        reader
            .poll(|op| {
                seen8.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll 8");
        assert_eq!(
            seen8,
            vec![(PurgeMode::Prefix, "http://inv.example/".into())]
        );

        // 8. Cumulative follow-up batch (`response_filter` adding a target right after upstream
        //    commit): a reader still at `G1 - 1` replays BOTH batches without a full flush, while
        //    a real gap (intervening writer) still triggers `Prefix ""`.
        let op_first = uncond(PurgeMode::Exact, "http://inv.example/first".into());
        let op_added = uncond(PurgeMode::Exact, "http://inv.example/added".into());
        let g10 = writer
            .publish_batch_with_fallback(std::slice::from_ref(&op_first), None)
            .expect("first batch");
        assert_eq!(g10, 10);
        let g11 = writer
            .publish_batch_with_fallback(
                std::slice::from_ref(&op_added),
                Some((g10, std::slice::from_ref(&op_first))),
            )
            .expect("followup batch");
        assert_eq!(g11, 11);
        let mut seen_cum = Vec::new();
        reader
            .poll(|op| {
                seen_cum.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll cumulative");
        assert_eq!(
            seen_cum,
            vec![
                (PurgeMode::Exact, "http://inv.example/first".into()),
                (PurgeMode::Exact, "http://inv.example/added".into()),
            ]
        );

        // Intervening writer breaks contiguous follow-up -> reader at 11 sees real gap -> full flush.
        let g12 = writer
            .publish_batch_with_fallback(std::slice::from_ref(&op_first), None)
            .expect("g12");
        let _g13_intervening = writer
            .publish_batch_with_fallback(
                &[uncond(PurgeMode::Exact, "http://inv.example/other".into())],
                None,
            )
            .expect("g13");
        let _g14_stale_followup = writer
            .publish_batch_with_fallback(
                std::slice::from_ref(&op_added),
                Some((g12, std::slice::from_ref(&op_first))),
            )
            .expect("g14");
        let mut seen_gap = Vec::new();
        reader
            .poll(|op| {
                seen_gap.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll real gap");
        assert_eq!(seen_gap, vec![(PurgeMode::Prefix, String::new())]);

        // 9. Reverse compatibility: legacy writer (record with no `batch_ops` field) -> new reader.
        let legacy_written = LegacyPurgeHead {
            cache_id: "c1".into(),
            generation: 15,
            mode: PurgeMode::Exact,
            target: "http://inv.example/from-legacy".into(),
        };
        std::fs::write(
            &writer.head_path,
            serde_json::to_vec(&legacy_written).expect("legacy json"),
        )
        .expect("write legacy head");
        let mut seen_legacy = Vec::new();
        reader
            .poll(|op| {
                seen_legacy.push((op.mode.clone(), op.target.clone()));
                1
            })
            .expect("poll legacy");
        assert_eq!(
            seen_legacy,
            vec![(PurgeMode::Exact, "http://inv.example/from-legacy".into())]
        );

        // 10. Tampered cumulative metadata (`covers_from_generation` claiming > 1 skipped
        //     generation on `generation == 3`) MUST be rejected as corrupt without advancing
        //     the reader's cursor!
        let fresh_dir = std::env::temp_dir().join(format!(
            "gateaegis-batch-corrupt-cum-{}-{}",
            std::process::id(),
            super::super::unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&fresh_dir);
        std::fs::create_dir_all(&fresh_dir).expect("mkdir fresh");
        let w2 = DurablePurgeBus::new(&fresh_dir, "c1".into()).expect("w2");
        let r2 = DurablePurgeBus::new(&fresh_dir, "c1".into()).expect("r2");
        let op_a = uncond(PurgeMode::Exact, "http://inv.example/a".into());
        let op_b = uncond(PurgeMode::Exact, "http://inv.example/b".into());
        let op_c = uncond(PurgeMode::Exact, "http://inv.example/c".into());
        assert_eq!(
            w2.publish_batch_with_fallback(std::slice::from_ref(&op_a), None)
                .expect("g1"),
            1
        );
        let g2 = w2
            .publish_batch_with_fallback(std::slice::from_ref(&op_b), None)
            .expect("g2");
        assert_eq!(g2, 2);
        let g3 = w2
            .publish_batch_with_fallback(
                std::slice::from_ref(&op_c),
                Some((g2, std::slice::from_ref(&op_b))),
            )
            .expect("g3");
        assert_eq!(g3, 3);
        let mut head_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&w2.head_path).expect("read g3"))
                .expect("parse g3");
        head_json["covers_from_generation"] = serde_json::json!(1u64);
        std::fs::write(
            &w2.head_path,
            serde_json::to_vec(&head_json).expect("tamper json"),
        )
        .expect("write tampered head");
        assert!(
            r2.poll(|_| unreachable!("corrupt cumulative range must not apply"))
                .is_err()
        );
        // Cursor must remain at 0 so a subsequent valid head still triggers full recovery.
        assert_eq!(*r2.last_generation.lock().expect("cursor"), 0);

        // 11. Incomplete `cumulative_ops` dropping current-generation `batch_ops` (`/c`) MUST be
        //     rejected without invoking callback or advancing cursor.
        let mut missing_cur = serde_json::json!({
            "cache_id": "c1",
            "generation": 3u64,
            "mode": "prefix",
            "target": "",
            "batch_ops": [op_c],
            "covers_from_generation": 2u64,
            "cumulative_ops": [op_b],
        });
        std::fs::write(
            &w2.head_path,
            serde_json::to_vec(&missing_cur).expect("missing cur json"),
        )
        .expect("write missing cur");
        assert!(
            r2.poll(|_| unreachable!("incomplete cumulative_ops must not apply"))
                .is_err()
        );
        assert_eq!(*r2.last_generation.lock().expect("cursor"), 0);

        // 12. Generation 1 with `cumulative_ops` and omitted `covers_from_generation` MUST be
        //     rejected without invoking callback or advancing cursor.
        missing_cur["generation"] = serde_json::json!(1u64);
        missing_cur
            .as_object_mut()
            .expect("obj")
            .remove("covers_from_generation");
        std::fs::write(
            &w2.head_path,
            serde_json::to_vec(&missing_cur).expect("gen1 cum json"),
        )
        .expect("write gen1 cum");
        assert!(
            r2.poll(|_| unreachable!("generation 1 cumulative_ops must not apply"))
                .is_err()
        );
        assert_eq!(*r2.last_generation.lock().expect("cursor"), 0);

        // 13. Tampered cumulative record omitting ONLY the previous generation (`/b`), keeping
        //     only current-generation `/c` (with either original or stripped
        //     `cumulative_integrity`), MUST be rejected without invoking callback or advancing
        //     cursor; restoring the intact record then replays both `/b` and `/c`.
        let integrity_dir =
            std::env::temp_dir().join(format!("gateaegis-batch-integrity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&integrity_dir);
        std::fs::create_dir_all(&integrity_dir).expect("integrity dir");
        let w3 = DurablePurgeBus::new(&integrity_dir, "c1".into()).expect("w3");
        let r3 = DurablePurgeBus::new(&integrity_dir, "c1".into()).expect("r3");
        let op_a = BatchPurgeOp::unconditional(PurgeMode::Exact, "http://inv.example/a".into());
        let g1_int = w3
            .publish_batch_with_fallback(std::slice::from_ref(&op_a), None)
            .expect("g1 int");
        assert_eq!(g1_int, 1);
        assert_eq!(r3.poll(|_| 1).expect("poll g1"), 1);
        assert_eq!(*r3.last_generation.lock().expect("cursor"), 1);

        let g2_int = w3
            .publish_batch_with_fallback(std::slice::from_ref(&op_b), None)
            .expect("g2 int");
        assert_eq!(g2_int, 2);
        let g3_int = w3
            .publish_batch_with_fallback(
                std::slice::from_ref(&op_c),
                Some((g2_int, std::slice::from_ref(&op_b))),
            )
            .expect("g3 int");
        assert_eq!(g3_int, 3);
        let intact_g3_bytes = std::fs::read(&w3.head_path).expect("read intact g3");

        // 13a. Drop `/b` from `cumulative_ops` while keeping `cumulative_integrity`.
        let mut drop_prev_json: serde_json::Value =
            serde_json::from_slice(&intact_g3_bytes).expect("parse g3");
        drop_prev_json["cumulative_ops"] = serde_json::json!([op_c]);
        std::fs::write(
            &w3.head_path,
            serde_json::to_vec(&drop_prev_json).expect("drop prev json"),
        )
        .expect("write drop prev");
        assert!(
            r3.poll(|_| unreachable!("omitted previous-generation cumulative_ops must not apply"))
                .is_err()
        );
        assert_eq!(*r3.last_generation.lock().expect("cursor"), 1);

        // 13b. Strip `cumulative_integrity` completely while keeping `cumulative_ops = [/c]`.
        drop_prev_json
            .as_object_mut()
            .expect("obj")
            .remove("cumulative_integrity");
        std::fs::write(
            &w3.head_path,
            serde_json::to_vec(&drop_prev_json).expect("stripped integrity json"),
        )
        .expect("write stripped integrity");
        assert!(
            r3.poll(|_| unreachable!("missing cumulative_integrity must not apply"))
                .is_err()
        );
        assert_eq!(*r3.last_generation.lock().expect("cursor"), 1);

        // 13c. Restoring the intact generation 3 record replays both `/b` and `/c`.
        std::fs::write(&w3.head_path, &intact_g3_bytes).expect("restore intact g3");
        let mut replayed_int = Vec::new();
        assert_eq!(
            r3.poll(|op| {
                replayed_int.push(op.target.clone());
                1
            })
            .expect("poll intact g3"),
            2
        );
        assert_eq!(
            replayed_int,
            vec!["http://inv.example/b", "http://inv.example/c"]
        );
        assert_eq!(*r3.last_generation.lock().expect("cursor"), 3);

        let _ = std::fs::remove_dir_all(integrity_dir);
        let _ = std::fs::remove_dir_all(fresh_dir);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn drift_check_coalescing_preserves_integrity_and_real_gap_flushes() {
        /// Mirrors the pre-extension 2-generation wire schema so this test proves older builds
        /// can still parse, validate, poll, and publish alongside multi-generation drift records.
        #[derive(Debug, Deserialize)]
        struct ParentWirePurgeHead {
            cache_id: String,
            generation: u64,
            #[serde(default)]
            batch_ops: Vec<BatchPurgeOp>,
            #[serde(default)]
            covers_from_generation: Option<u64>,
            #[serde(default)]
            cumulative_ops: Vec<BatchPurgeOp>,
            #[serde(default)]
            cumulative_integrity: Option<String>,
        }

        let validate_as_parent = |bytes: &[u8]| -> ParentWirePurgeHead {
            let h: ParentWirePurgeHead =
                serde_json::from_slice(bytes).expect("parent must parse head");
            assert_eq!(h.cache_id, "c1");
            assert!(h.generation > 0);
            if h.covers_from_generation.is_some()
                || !h.cumulative_ops.is_empty()
                || h.cumulative_integrity.is_some()
            {
                assert!(h.generation >= 2);
                assert_eq!(h.covers_from_generation, Some(h.generation - 1));
                assert_ne!(h.cumulative_ops.len(), 0);
                assert_ne!(h.batch_ops.len(), 0);
                assert!(cumulative_covers_batch(&h.cumulative_ops, &h.batch_ops));
                let expected = compute_cumulative_integrity(
                    &h.cache_id,
                    h.generation,
                    h.generation - 1,
                    &h.batch_ops,
                    &h.cumulative_ops,
                )
                .expect("parent integrity");
                assert_eq!(h.cumulative_integrity.as_deref(), Some(expected.as_str()));
            }
            h
        };

        let dir = std::env::temp_dir().join(format!(
            "gateaegis-drift-coalesce-{}-{}",
            std::process::id(),
            super::super::unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let writer = DurablePurgeBus::new(&dir, "c1".into()).expect("writer");
        let r_caught_up = DurablePurgeBus::new(&dir, "c1".into()).expect("r_caught_up");
        let r_mid = DurablePurgeBus::new(&dir, "c1".into()).expect("r_mid");
        let r_behind = DurablePurgeBus::new(&dir, "c1".into()).expect("r_behind");

        let op_real = BatchPurgeOp::unconditional(PurgeMode::Exact, "http://inv.example/a".into());
        let drift_a = BatchPurgeOp::drift_check_only("http://inv.example/".into(), "fp-a".into());
        let drift_b = BatchPurgeOp::drift_check_only("http://other.example/".into(), "fp-b".into());

        // Gen 1: real Exact purge. `r_caught_up` & `r_mid` consume it; `r_behind` stays at 0.
        assert_eq!(
            writer
                .publish_batch_with_fallback(std::slice::from_ref(&op_real), None)
                .expect("g1"),
            1
        );
        assert_eq!(r_caught_up.poll(|_| 1).expect("poll g1"), 1);
        assert_eq!(r_mid.poll(|_| 1).expect("mid poll g1"), 1);

        // Gen 2 (`drift_a`): `r_mid` consumes gen 2 (cursor 2), then misses gen 3 & 4 (`drift_b`).
        assert_eq!(
            writer
                .publish_batch_with_fallback(std::slice::from_ref(&drift_a), None)
                .expect("g2"),
            2
        );
        assert_eq!(r_mid.poll(|_| 1).expect("mid poll g2"), 1);
        assert_eq!(*r_mid.last_generation.lock().expect("cursor"), 2);

        // Gen 3 & 4 (`drift_b`): 3-generation drift run 2..=4.
        assert_eq!(
            writer
                .publish_batch_with_fallback(std::slice::from_ref(&drift_b), None)
                .expect("g3"),
            3
        );
        assert_eq!(
            writer
                .publish_batch_with_fallback(std::slice::from_ref(&drift_b), None)
                .expect("g4"),
            4
        );

        let intact_g4 = std::fs::read(&writer.head_path).expect("read g4 bytes");
        // Older 2-generation readers/writers MUST accept gen 4 (`covers_from_generation == 3`).
        let parent_view = validate_as_parent(&intact_g4);
        assert_eq!(parent_view.generation, 4);
        assert_eq!(parent_view.covers_from_generation, Some(3));

        let head4 = writer.read().expect("read g4").expect("some g4");
        assert_eq!(head4.generation, 4);
        assert_eq!(head4.covers_from_generation, Some(3));
        assert_eq!(head4.drift_history_from_generation, Some(2));
        assert_eq!(
            head4.drift_history_ops,
            vec![
                DriftHistoryEntry {
                    op: drift_a.clone(),
                    last_seen_generation: 2,
                },
                DriftHistoryEntry {
                    op: drift_b.clone(),
                    last_seen_generation: 4,
                },
            ]
        );
        assert!(head4.drift_history_integrity.is_some());

        // Tampering `drift_history_from_generation` (2 -> 1), dropping an entry, or mutating
        // `last_seen_generation` MUST fail integrity verification without advancing cursor.
        for tamper in [
            |v: &mut serde_json::Value| {
                v["drift_history_from_generation"] = serde_json::json!(1u64);
            },
            |v: &mut serde_json::Value| {
                v["drift_history_ops"] = serde_json::json!([DriftHistoryEntry {
                    op: BatchPurgeOp::drift_check_only(
                        "http://other.example/".into(),
                        "fp-b".into()
                    ),
                    last_seen_generation: 4,
                }]);
            },
            |v: &mut serde_json::Value| {
                v["drift_history_ops"][0]["last_seen_generation"] = serde_json::json!(3u64);
            },
            |v: &mut serde_json::Value| {
                v.as_object_mut()
                    .expect("obj")
                    .remove("drift_history_integrity");
            },
        ] {
            let mut val: serde_json::Value = serde_json::from_slice(&intact_g4).expect("parse g4");
            tamper(&mut val);
            std::fs::write(&writer.head_path, serde_json::to_vec(&val).expect("ser"))
                .expect("write");
            assert!(
                r_caught_up
                    .poll(|_| unreachable!("tampered drift history must not apply"))
                    .is_err()
            );
            assert_eq!(*r_caught_up.last_generation.lock().expect("cursor"), 1);
        }

        // Restore intact gen 4:
        // - `r_caught_up` (cursor 1) replays BOTH `drift_a` (gen 2) and `drift_b` (gen 4).
        // - `r_mid` (cursor 2) replays ONLY `drift_b` (gen 4), NOT already-consumed `drift_a`!
        // - `r_behind` (cursor 0, missed real gen 1) MUST perform a full flush (`Prefix ""`).
        std::fs::write(&writer.head_path, &intact_g4).expect("restore g4");
        let mut seen_caught_up = Vec::new();
        assert_eq!(
            r_caught_up
                .poll(|op| {
                    seen_caught_up.push(op.clone());
                    1
                })
                .expect("poll caught up"),
            2
        );
        assert_eq!(seen_caught_up, vec![drift_a.clone(), drift_b.clone()]);
        assert_eq!(*r_caught_up.last_generation.lock().expect("cursor"), 4);

        let mut seen_mid = Vec::new();
        assert_eq!(
            r_mid
                .poll(|op| {
                    seen_mid.push(op.clone());
                    1
                })
                .expect("poll mid"),
            1
        );
        assert_eq!(seen_mid, vec![drift_b.clone()]);
        assert_eq!(*r_mid.last_generation.lock().expect("cursor"), 4);

        let mut seen_behind = Vec::new();
        assert_eq!(
            r_behind
                .poll(|op| {
                    seen_behind.push((op.mode.clone(), op.target.clone()));
                    1
                })
                .expect("poll behind"),
            1
        );
        assert_eq!(seen_behind, vec![(PurgeMode::Prefix, String::new())]);
        assert_eq!(*r_behind.last_generation.lock().expect("cursor"), 4);

        // Re-appearing `drift_a` at gen 5 updates `last_seen_generation` from 2 -> 5 so `r_mid`
        // (at cursor 4) applies it cleanly.
        assert_eq!(
            writer
                .publish_batch_with_fallback(std::slice::from_ref(&drift_a), None)
                .expect("g5"),
            5
        );
        let head5 = writer.read().expect("read g5").expect("some g5");
        assert_eq!(head5.drift_history_from_generation, Some(2));
        assert!(
            head5
                .drift_history_ops
                .iter()
                .any(|e| e.op == drift_a && e.last_seen_generation == 5)
        );
        let mut seen_mid5 = Vec::new();
        assert_eq!(
            r_mid
                .poll(|op| {
                    seen_mid5.push(op.clone());
                    1
                })
                .expect("poll mid g5"),
            1
        );
        assert_eq!(seen_mid5, vec![drift_a.clone()]);

        // Mixed cumulative record followed by a new drift-check-only write MUST NOT claim to cover
        // the earlier non-drift generation:
        // Gen 6 = Exact(/x), Gen 7 = followup drift_a (covers_from = 6, mixed cumulative),
        // Gen 8 = drift_b -> drift_history_from_generation = Some(7), covers_from = Some(7).
        let op_x = BatchPurgeOp::unconditional(PurgeMode::Exact, "http://inv.example/x".into());
        assert_eq!(
            writer
                .publish_batch_with_fallback(std::slice::from_ref(&op_x), None)
                .expect("g6"),
            6
        );
        assert_eq!(r_caught_up.poll(|_| 1).expect("poll g6"), 1);
        assert_eq!(
            writer
                .publish_batch_with_fallback(
                    std::slice::from_ref(&drift_a),
                    Some((6, std::slice::from_ref(&op_x))),
                )
                .expect("g7"),
            7
        );
        assert_eq!(
            writer
                .publish_batch_with_fallback(std::slice::from_ref(&drift_b), None)
                .expect("g8"),
            8
        );
        let head8 = writer.read().expect("read g8").expect("some g8");
        assert_eq!(head8.covers_from_generation, Some(7));
        assert_eq!(head8.drift_history_from_generation, Some(7));

        let mut seen_c6 = Vec::new();
        assert_eq!(
            r_caught_up
                .poll(|op| {
                    seen_c6.push(op.clone());
                    1
                })
                .expect("poll c6"),
            2
        );
        assert_eq!(seen_c6, vec![drift_a.clone(), drift_b.clone()]);

        let mut seen_c5 = Vec::new();
        assert_eq!(
            r_behind
                .poll(|op| {
                    seen_c5.push((op.mode.clone(), op.target.clone()));
                    1
                })
                .expect("poll c5"),
            1
        );
        assert_eq!(seen_c5, vec![(PurgeMode::Prefix, String::new())]);

        // Drift-history-only >64 KiB overflow across many distinct origins MUST shed ONLY
        // `drift_history_*` and keep the current generation's small `only_on_routing_mismatch` op
        // intact (NOT downgraded to unconditional `Prefix`!).
        let overflow_dir = std::env::temp_dir().join(format!(
            "gateaegis-drift-hist-overflow-{}-{}",
            std::process::id(),
            super::super::unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&overflow_dir);
        std::fs::create_dir_all(&overflow_dir).expect("mkdir overflow");
        let w_ov = DurablePurgeBus::new(&overflow_dir, "c1".into()).expect("w_ov");
        let pad_a = "a".repeat(48);
        let pad_b = "b".repeat(48);
        let pad_c = "c".repeat(48);
        let mut shed_observed = false;
        for idx in 1..=260u32 {
            let op = BatchPurgeOp::drift_check_only(
                format!("https://n{idx:03}.{pad_a}.{pad_b}.{pad_c}.example/"),
                "0123456789abcdef0123456789abcdef".into(),
            );
            let g = w_ov
                .publish_batch_with_fallback(std::slice::from_ref(&op), None)
                .expect("publish distinct origin");
            let raw = std::fs::read(&w_ov.head_path).expect("read ov head");
            let _ = validate_as_parent(&raw);
            let parsed = w_ov.read().expect("read ov").expect("some ov");
            assert_eq!(parsed.generation, g);
            assert_eq!(
                parsed.batch_ops,
                vec![op.clone()],
                "small current-generation drift-check op must stay exact even when drift history overflows"
            );
            if idx > 10 && parsed.drift_history_from_generation.is_none() {
                shed_observed = true;
                assert_eq!(parsed.covers_from_generation, Some(g - 1));
                break;
            }
        }
        assert!(
            shed_observed,
            "expected drift_history overflow shedding within 260 distinct origins"
        );

        // Single huge (>64 KiB) drift-check op itself still downgrades cleanly to valid head.
        let huge_drift = BatchPurgeOp::drift_check_only(
            format!("http://inv.example/{}", "x".repeat(66_000)),
            "fp-huge".into(),
        );
        let g_huge = w_ov
            .publish_batch_with_fallback(std::slice::from_ref(&huge_drift), None)
            .expect("huge overflow");
        let head_huge = w_ov.read().expect("read huge").expect("some huge");
        assert_eq!(head_huge.generation, g_huge);
        assert!(head_huge.drift_history_from_generation.is_none());

        // Pure drift-check-only follow-up (`followup = Some(...)`) MUST preserve the preceding
        // pure drift-check history across 3+ generations instead of forcing a full cache flush.
        let fu_dir = std::env::temp_dir().join(format!(
            "gateaegis-drift-followup-{}-{}",
            std::process::id(),
            super::super::unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&fu_dir);
        std::fs::create_dir_all(&fu_dir).expect("mkdir fu");
        let w_fu = DurablePurgeBus::new(&fu_dir, "c1".into()).expect("w_fu");
        let r_fu = DurablePurgeBus::new(&fu_dir, "c1".into()).expect("r_fu");
        assert_eq!(
            w_fu.publish_batch_with_fallback(std::slice::from_ref(&drift_a), None)
                .expect("fu g1"),
            1
        );
        assert_eq!(
            w_fu.publish_batch_with_fallback(std::slice::from_ref(&drift_b), None)
                .expect("fu g2"),
            2
        );
        assert_eq!(
            w_fu.publish_batch_with_fallback(
                std::slice::from_ref(&drift_b),
                Some((2, std::slice::from_ref(&drift_b))),
            )
            .expect("fu g3"),
            3
        );
        let head_fu3 = w_fu.read().expect("read fu3").expect("some fu3");
        assert_eq!(head_fu3.covers_from_generation, Some(2));
        assert_eq!(head_fu3.drift_history_from_generation, Some(1));
        let mut seen_fu = Vec::new();
        assert_eq!(
            r_fu.poll(|op| {
                seen_fu.push(op.clone());
                1
            })
            .expect("poll fu3"),
            2
        );
        assert_eq!(seen_fu, vec![drift_a.clone(), drift_b.clone()]);
        let _ = std::fs::remove_dir_all(fu_dir);

        let _ = std::fs::remove_dir_all(overflow_dir);
        let _ = std::fs::remove_dir_all(dir);
    }
}
