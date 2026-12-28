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

/// The latest durable purge record. A generation gap means a process missed one or more records;
/// readers then perform a bounded full invalidation before applying the latest record, unless
/// `covers_from_generation` + `cumulative_ops` provides an exact contiguous replay of the missed
/// immediately preceding generation (e.g. a `response_filter` follow-up after upstream commit).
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
    /// When set to `G` (for `generation == G + 1`), indicates no intervening writer published
    /// between `G` and `generation` and `cumulative_ops` holds the complete deduplicated set of
    /// operations for `G..=generation`. Readers at `last == G - 1` replay `cumulative_ops`
    /// without triggering a full-cache flush.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    covers_from_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cumulative_ops: Vec<BatchPurgeOp>,
    /// SHA-256 integrity digest binding `(cache_id, generation, covers_from_generation,
    /// batch_ops, cumulative_ops)` whenever a cumulative follow-up record is published, so
    /// partial corruption dropping either prior- or current-generation entries is rejected
    /// before advancing the reader cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cumulative_integrity: Option<String>,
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
        if head
            .batch_ops
            .iter()
            .chain(head.cumulative_ops.iter())
            .any(|op| op.only_on_routing_mismatch && op.routing_fingerprint.is_none())
        {
            return Err(invalid());
        }
        // Validate cumulative follow-up invariants strictly: a cumulative record is valid ONLY
        // when `generation >= 2`, `covers_from_generation == Some(generation - 1)`, both
        // `batch_ops` and `cumulative_ops` are non-empty, `cumulative_ops` covers every op in
        // `batch_ops`, AND `cumulative_integrity` matches the canonical SHA-256 digest of the
        // two-generation record (detecting omission of either previous- or current-generation ops).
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
        let cur_gen = self.read()?.map_or(0, |head| head.generation);
        let generation = cur_gen
            .checked_add(1)
            .ok_or_else(|| Error::ConfigValidation("purge generation exhausted".into()))?;

        let (covers_from_generation, cumulative_ops) = if allow_oversize_fallback
            && let Some((prev_gen, prev_ops)) = followup
            && prev_gen > 0
            && cur_gen == prev_gen
        {
            let mut combined = Vec::with_capacity(prev_ops.len() + deduped.len());
            combined.extend_from_slice(prev_ops);
            combined.extend_from_slice(&deduped);
            (Some(prev_gen), dedup_batch_ops(&combined))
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

        let mut bytes = serde_json::to_vec(&DurablePurgeHead {
            cache_id: self.cache_id.clone(),
            generation,
            mode,
            target,
            batch_ops,
            covers_from_generation,
            cumulative_ops: cumulative_ops.clone(),
            cumulative_integrity,
        })
        .map_err(|err| Error::ConfigValidation(format!("serializing purge event: {err}")))?;

        if bytes.len() > MAX_BYTES {
            if !allow_oversize_fallback {
                return Err(Error::ConfigValidation(
                    "serialized purge event exceeds 64 KiB".into(),
                ));
            }
            let batch_fb = common_origin_fallback_ops(&deduped);
            let cum_fb =
                covers_from_generation.and_then(|_| common_origin_fallback_ops(&cumulative_ops));

            let fallback_head =
                if batch_fb.is_none() && (covers_from_generation.is_none() || cum_fb.is_none()) {
                    DurablePurgeHead {
                        cache_id: self.cache_id.clone(),
                        generation,
                        mode: PurgeMode::Prefix,
                        target: String::new(),
                        batch_ops: Vec::new(),
                        covers_from_generation: None,
                        cumulative_ops: Vec::new(),
                        cumulative_integrity: None,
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
            if delta == 2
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
}
