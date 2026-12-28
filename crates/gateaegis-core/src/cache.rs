//! RFC 9111 hierarchical L1 (in-memory) + L2 (disk) HTTP cache with non-shared-safe Collapsed
//! Forwarding, Streaming Tee, finite `Vary`/`Accept-Encoding` normalization, conditional
//! revalidation (`304` merge), `stale-while-revalidate`/`stale-if-error` (RFC 5861), `Range`
//! (`206`) + strong-ETag `If-Range`, binary-framed Pure-Rust AEAD L2 encryption at rest, and
//! exact/prefix/tag Purge.

mod fill;

#[cfg(test)]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use gateaegis_tls::fill_os_random;
use http::header::{
    ACCEPT_ENCODING, AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, DATE, ETAG, HeaderName, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE,
    IF_UNMODIFIED_SINCE, LAST_MODIFIED, LOCATION, RANGE, SET_COOKIE, UPGRADE, VARY,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::Error;
use crate::body::{GateBody, RequestBody, ResponsePipe};
use crate::handler::CachePolicyDecision;
use crate::proxy::{ProxyHeaderOverrides, copy_end_to_end_headers};

const L2_MAGIC_PLAIN: &[u8; 4] = b"GAP2";
const L2_MAGIC_ENCRYPTED: &[u8; 4] = b"GAE2";
const MAX_EXTERNAL_VARIANT_KEYS: usize = 4096;
mod purge;
use purge::DurablePurgeBus;

/// Only cacheable public fetches may use the configured shield.
#[derive(Clone, Copy)]
pub(crate) struct ShieldFetch;

#[derive(Clone, Copy)]
pub(crate) struct ShieldRoute;

/// Post-filter outbound request header snapshot attached to responses produced inside
/// upstream forwarding so RFC 9111 cacheability (`Authorization`) and `Vary` secondary keys
/// strictly reflect the actual final request transmitted to origin.
#[derive(Clone, Debug)]
pub(crate) struct PostFilterRequestSnapshot {
    pub(crate) headers: HeaderMap,
    pub(crate) has_authorization: bool,
}

/// Request extension marker instructing the upstream forwarder to attach a
/// [`PostFilterRequestSnapshot`] of the final wire headers (after `upstream_request_filter` and
/// `proxy_set_header` / `proxy_hide_header`) onto the response.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CaptureFinalRequestHeaders;

/// Response extension marker preventing a synthetic proxy error or failover response (including
/// gRPC HTTP `200 OK` error frames) from ever being stored in the cache, even under route
/// `valid_statuses` or `CachePolicyDecision::OverrideTtlSecs`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DoNotCacheResponse;

/// Cross-generation synchronization & invalidation fence shared across hot reloads that reuse the
/// same external [`CacheStorage`] backend.
///
/// Global lock hierarchy across all cache methods:
/// `ExternalStorageCoordinator::lock -> HierarchicalCache::disk_commit -> HierarchicalCache::state`.
#[derive(Default)]
pub(crate) struct ExternalStorageCoordinator {
    lock: Mutex<()>,
    epoch: AtomicU64,
    active: Mutex<Weak<HierarchicalCache>>,
    #[cfg(test)]
    waiters: AtomicUsize,
}

impl ExternalStorageCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            lock: Mutex::new(()),
            epoch: AtomicU64::new(1),
            active: Mutex::new(Weak::new()),
            #[cfg(test)]
            waiters: AtomicUsize::new(0),
        }
    }

    pub(crate) fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn acquire_lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, ()>, std::sync::PoisonError<std::sync::MutexGuard<'_, ()>>>
    {
        #[cfg(test)]
        {
            match self.lock.try_lock() {
                Ok(g) => Ok(g),
                Err(std::sync::TryLockError::WouldBlock) => {
                    self.waiters.fetch_add(1, Ordering::AcqRel);
                    let res = self.lock.lock();
                    self.waiters.fetch_sub(1, Ordering::AcqRel);
                    res
                }
                Err(std::sync::TryLockError::Poisoned(err)) => Err(err),
            }
        }
        #[cfg(not(test))]
        {
            self.lock.lock()
        }
    }

    pub(crate) fn register_active(&self, cache: &Arc<HierarchicalCache>) {
        if let Ok(mut slot) = self.active.lock() {
            *slot = Arc::downgrade(cache);
        }
    }

    fn active_cache(&self) -> Option<Arc<HierarchicalCache>> {
        self.active.lock().ok().and_then(|w| w.upgrade())
    }
}

/// Purge scope supported by the admin API and [`HierarchicalCache::purge`].
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PurgeMode {
    /// Remove entries whose primary key (`host + path[?query]`) matches exactly.
    Exact,
    /// Remove entries whose primary key starts with `key`.
    Prefix,
    /// Remove entries carrying a matching `Cache-Tag` or `Surrogate-Key` token.
    Tag,
}

/// Pluggable cache storage trait (extensible by Rust library consumers).
pub trait CacheStorage: Send + Sync + 'static {
    /// Looks up a cached entry by `(primary_key, secondary_key)`.
    fn get(&self, primary_key: &str, secondary_key: &str) -> Option<Arc<CachedEntry>>;
    /// Stores a validated entry under `(primary_key, secondary_key)`.
    fn put(&self, primary_key: &str, secondary_key: &str, entry: Arc<CachedEntry>);
    /// Purges matching entries and returns the number of entries removed.
    fn purge(&self, mode: &PurgeMode, target: &str) -> usize;
}

/// Serializable metadata stored separately from raw body bytes in binary-framed L2 disk files
/// (avoids 4x JSON byte-array serialization bloat).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedEntryMeta {
    primary_key: String,
    secondary_key: String,
    upstream_id: String,
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    stored_at_secs: u64,
    #[serde(default)]
    initial_age_secs: u64,
    max_age_secs: u64,
    stale_while_revalidate_secs: u64,
    stale_if_error_secs: u64,
    must_revalidate: bool,
    vary_headers: Vec<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    tags: Vec<String>,
}

/// Immutable cached HTTP response stored across L1 (RAM) and L2 (disk).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedEntry {
    /// Primary cache key (`<host><public_path>[?<query>]`).
    pub primary_key: String,
    /// Collision-free SHA-256 secondary key derived from upstream identity + normalized `Vary` headers.
    pub secondary_key: String,
    /// Target upstream identifier preventing cross-route/cross-upstream key collisions (H-1).
    pub upstream_id: String,
    /// HTTP status code (`200`, `203`, `204`, `300`, `301`, `404`, `410`, etc.).
    pub status: u16,
    /// Serialized end-to-end response headers `(lowercase_name, raw_bytes)`.
    pub headers: Vec<(String, Vec<u8>)>,
    /// Cached response body bytes.
    pub body: Vec<u8>,
    /// Unix epoch seconds when the response was stored.
    pub stored_at_secs: u64,
    /// RFC 9111 §4.2.3 corrected initial age in seconds (from upstream `Age`, `Date`, and
    /// request-to-response delay).
    #[serde(default)]
    pub initial_age_secs: u64,
    /// Freshness lifetime in seconds (from `s-maxage` / `max-age`).
    pub max_age_secs: u64,
    /// `stale-while-revalidate` window in seconds (RFC 5861).
    pub stale_while_revalidate_secs: u64,
    /// `stale-if-error` window in seconds (RFC 5861).
    pub stale_if_error_secs: u64,
    /// Whether `must-revalidate`, `proxy-revalidate`, or `no-cache` was specified by origin.
    pub must_revalidate: bool,
    /// Parsed `Vary` header names (lowercase).
    pub vary_headers: Vec<String>,
    /// Optional `ETag` validator.
    pub etag: Option<String>,
    /// Optional `Last-Modified` validator.
    pub last_modified: Option<String>,
    /// Parsed `Cache-Tag` / `Surrogate-Key` tokens for tag invalidation.
    pub tags: Vec<String>,
}

impl CachedEntry {
    fn to_meta(&self) -> CachedEntryMeta {
        CachedEntryMeta {
            primary_key: self.primary_key.clone(),
            secondary_key: self.secondary_key.clone(),
            upstream_id: self.upstream_id.clone(),
            status: self.status,
            headers: self.headers.clone(),
            stored_at_secs: self.stored_at_secs,
            initial_age_secs: self.initial_age_secs,
            max_age_secs: self.max_age_secs,
            stale_while_revalidate_secs: self.stale_while_revalidate_secs,
            stale_if_error_secs: self.stale_if_error_secs,
            must_revalidate: self.must_revalidate,
            vary_headers: self.vary_headers.clone(),
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
            tags: self.tags.clone(),
        }
    }

    fn from_meta_and_body(meta: CachedEntryMeta, body: Vec<u8>) -> Self {
        Self {
            primary_key: meta.primary_key,
            secondary_key: meta.secondary_key,
            upstream_id: meta.upstream_id,
            status: meta.status,
            headers: meta.headers,
            body,
            stored_at_secs: meta.stored_at_secs,
            initial_age_secs: meta.initial_age_secs,
            max_age_secs: meta.max_age_secs,
            stale_while_revalidate_secs: meta.stale_while_revalidate_secs,
            stale_if_error_secs: meta.stale_if_error_secs,
            must_revalidate: meta.must_revalidate,
            vary_headers: meta.vary_headers,
            etag: meta.etag,
            last_modified: meta.last_modified,
            tags: meta.tags,
        }
    }

    // Estimate retained capacity, not serialized length. The original fixed
    // allowance covers one header and per-entry bookkeeping. The shared map /
    // queue keys are charged separately. Allocator overhead is not an RSS cap.
    fn approx_bytes(&self) -> usize {
        let strings = |items: &Vec<String>| {
            items.capacity() * size_of::<String>()
                + items.iter().map(String::capacity).sum::<usize>()
        };
        256 + self.primary_key.capacity()
            + self.secondary_key.capacity()
            + self.upstream_id.capacity()
            + self.body.capacity()
            + self.headers.capacity().saturating_sub(1) * size_of::<(String, Vec<u8>)>()
            + self
                .headers
                .iter()
                .map(|(k, v)| k.capacity() + v.capacity())
                .sum::<usize>()
            + strings(&self.tags)
            + strings(&self.vary_headers)
            + self.etag.as_ref().map_or(0, String::capacity)
            + self.last_modified.as_ref().map_or(0, String::capacity)
    }

    fn age_secs(&self, now_secs: u64) -> u64 {
        self.initial_age_secs
            .saturating_add(now_secs.saturating_sub(self.stored_at_secs))
    }

    fn satisfies_request(&self, req_max_age: Option<u64>, now_secs: u64) -> bool {
        if let Some(max_age) = req_max_age
            && (max_age == 0 || self.age_secs(now_secs) > max_age)
        {
            return false;
        }
        true
    }

    /// Evaluates RFC 9111 + RFC 5861 freshness strictly:
    /// - `age < max_age_secs` => `Fresh`
    /// - `must_revalidate` => `Expired` (never serves stale on SWR or 5xx SIE per RFC 5861 §4)
    /// - `swr > 0 && stale_for < swr` => `StaleWhileRevalidate`
    /// - `sie > 0 && stale_for < sie` => `StaleIfErrorOnly`
    fn freshness(&self, now_secs: u64) -> FreshnessState {
        let age = self.age_secs(now_secs);
        if age < self.max_age_secs {
            return FreshnessState::Fresh;
        }
        if self.must_revalidate {
            return FreshnessState::Expired;
        }
        let stale_for = age.saturating_sub(self.max_age_secs);
        if self.stale_while_revalidate_secs > 0 && stale_for < self.stale_while_revalidate_secs {
            return FreshnessState::StaleWhileRevalidate;
        }
        if self.stale_if_error_secs > 0 && stale_for < self.stale_if_error_secs {
            return FreshnessState::StaleIfErrorOnly;
        }
        FreshnessState::Expired
    }

    fn to_header_map(&self) -> HeaderMap {
        let mut map = HeaderMap::with_capacity(self.headers.len() + 2);
        for (name, val) in &self.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(val),
            ) {
                map.append(hn, hv);
            }
        }
        map
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FreshnessState {
    Fresh,
    StaleWhileRevalidate,
    StaleIfErrorOnly,
    Expired,
}

/// Per-route declarative HTTP cache policy overrides (Nginx `proxy_cache_valid`,
/// `proxy_cache_bypass`, `proxy_no_cache`, and `proxy_cache_key` equivalents).
///
/// Safety invariants remain non-overridable: responses containing `Cache-Control: private` /
/// `no-store`, `Set-Cookie`, or `Vary: *` are NEVER cached even if `valid_statuses` matches.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteCacheRules {
    /// Stream eligible shared GET fills to followers after variant and policy checks.
    #[serde(default)]
    pub streaming_fill: bool,
    /// Fallback cache TTL in seconds keyed by HTTP status code string (`"200"`, `"404"`) or
    /// `"any"` (used when origin omits explicit `max-age`/`s-maxage`, Nginx `proxy_cache_valid`).
    #[serde(default)]
    pub valid_statuses: BTreeMap<String, u64>,
    /// Request header matchers (`"X-Bypass"` or `"X-Bypass=1"`) that bypass cache lookup and
    /// fetch fresh from origin (Nginx `proxy_cache_bypass`).
    #[serde(default)]
    pub bypass_headers: Vec<String>,
    /// Request header matchers (`"X-No-Cache"` or `"X-No-Cache=1"`) that prevent storing the
    /// response into cache (Nginx `proxy_no_cache`).
    #[serde(default)]
    pub no_cache_headers: Vec<String>,
    /// Optional custom primary cache key template supporting `$scheme`, `$host`, `$http_host`,
    /// `$uri`, `$args`, `$request_uri` (Nginx `proxy_cache_key`).
    #[serde(default)]
    pub key_template: Option<String>,
}

/// Request extension attached by `server.rs` whenever a route's `auth_basic`, `auth_jwt`,
/// or `auth_request` succeeded, ensuring authenticated sessions (including Cookie/custom-header
/// JWT and subrequest auth) are NEVER shared across users or collapsed-forwarded unless origin
/// explicitly permits shared caching (H4).
#[derive(Clone, Copy, Debug)]
pub(crate) struct RouteAuthenticated;

impl RouteCacheRules {
    /// Returns `true` if no per-route cache overrides are configured.
    pub fn is_empty(&self) -> bool {
        self.valid_statuses.is_empty()
            && self.bypass_headers.is_empty()
            && self.no_cache_headers.is_empty()
            && self.key_template.is_none()
    }

    fn fallback_ttl_for_status(&self, status: StatusCode) -> Option<u64> {
        if let Some(&ttl) = self.valid_statuses.get(status.as_str()) {
            return Some(ttl);
        }
        self.valid_statuses
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("any"))
            .map(|(_, &ttl)| ttl)
    }

    fn should_bypass(&self, req_headers: &HeaderMap) -> bool {
        matches_any_header_rule(req_headers, &self.bypass_headers)
    }

    fn should_not_store(&self, req_headers: &HeaderMap) -> bool {
        matches_any_header_rule(req_headers, &self.no_cache_headers)
    }
}

fn matches_any_header_rule(headers: &HeaderMap, rules: &[String]) -> bool {
    for rule in rules {
        if let Some((name, expected)) = rule.split_once('=') {
            let trimmed_name = name.trim();
            let trimmed_val = expected.trim();
            if headers.get_all(trimmed_name).iter().any(|v| {
                v.to_str()
                    .is_ok_and(|s| s.trim().eq_ignore_ascii_case(trimmed_val))
            }) {
                return true;
            }
        } else {
            let trimmed_name = rule.trim();
            if headers
                .get_all(trimmed_name)
                .iter()
                .any(|v| v.to_str().is_ok_and(|s| !s.trim().is_empty()))
            {
                return true;
            }
        }
    }
    false
}

/// Configuration for [`HierarchicalCache`].
#[derive(Clone, Debug)]
pub struct HierarchicalCacheSpec {
    /// Cache identifier.
    pub id: String,
    /// L1 in-memory byte ceiling.
    pub memory_max_bytes: usize,
    /// Optional L2 disk persistence directory.
    pub disk_dir: Option<PathBuf>,
    /// L2 disk byte ceiling.
    pub disk_max_bytes: u64,
    /// Maximum size of a single cached object.
    pub max_object_bytes: usize,
    /// Enable non-shared-safe Collapsed Forwarding on cache misses.
    pub collapsed_forwarding: bool,
    /// Maximum secondary `Vary` variants retained per Primary Key.
    pub max_vary_variants: usize,
    /// Encrypt L2 disk cache entries at rest using Pure-Rust ChaCha20-Poly1305.
    pub encrypt_l2_at_rest: bool,
    /// Optional path to a persistent 32-byte raw or 64-hex-char symmetric key file for encrypted
    /// L2 persistence across restarts.
    pub l2_key_file: Option<PathBuf>,
    /// Optional operator-owned directory used for durable cross-process purge events.
    pub distributed_purge_dir: Option<PathBuf>,
}

/// Pure-Rust compact 4-bit Count-Min Sketch + Doorkeeper for W-TinyLFU frequency-biased L1
/// cache admission and eviction (4 KiB fixed memory, periodic aging/halving).
struct TinyLfuSketch {
    /// 4 rows × 2048 4-bit counters packed into 4096 bytes.
    rows: [[u8; 1024]; 4],
    doorkeeper: HashSet<u64>,
    sample_count: u32,
}

impl TinyLfuSketch {
    const WIDTH: usize = 2048;
    const RESET_THRESHOLD: u32 = 16_384;
    const MAX_DOORKEEPER: usize = 4_096;

    fn new() -> Self {
        Self {
            rows: [[0u8; 1024]; 4],
            doorkeeper: HashSet::with_capacity(256),
            sample_count: 0,
        }
    }

    // This hash is used only by the in-memory frequency sketch. Share the
    // per-cache hash builder; the persistent cache keys are independent.
    fn key_hash(&self, primary_key: &str, secondary_key: &str) -> u64 {
        self.doorkeeper
            .hasher()
            .hash_one((primary_key, secondary_key))
    }

    fn row_index(hash: u64, row: usize) -> usize {
        const SEEDS: [u64; 4] = [
            0x9e37_79b9_7f4a_7c15,
            0xbf58_476d_1ce4_e5b9,
            0x94d0_49bb_1331_11eb,
            0xd6e8_feb8_6659_fd93,
        ];
        const ROTATES: [u32; 4] = [0, 13, 26, 39];
        let mixed = hash.wrapping_mul(SEEDS[row]).rotate_left(ROTATES[row]);
        usize::try_from(mixed % (Self::WIDTH as u64)).unwrap_or(0)
    }

    fn get_counter(&self, row: usize, idx: usize) -> u8 {
        let byte = self.rows[row][idx / 2];
        if (idx & 1) == 0 {
            byte & 0x0f
        } else {
            byte >> 4
        }
    }

    fn inc_counter(&mut self, row: usize, idx: usize) {
        let slot = &mut self.rows[row][idx / 2];
        if (idx & 1) == 0 {
            let v = *slot & 0x0f;
            if v < 15 {
                *slot = (*slot & 0xf0) | (v + 1);
            }
        } else {
            let v = *slot >> 4;
            if v < 15 {
                *slot = (*slot & 0x0f) | ((v + 1) << 4);
            }
        }
    }

    fn increment(&mut self, hash: u64) {
        if self.doorkeeper.len() >= Self::MAX_DOORKEEPER {
            self.doorkeeper.clear();
        }
        if self.doorkeeper.insert(hash) {
            return;
        }
        for row in 0..4 {
            let idx = Self::row_index(hash, row);
            self.inc_counter(row, idx);
        }
        self.sample_count = self.sample_count.saturating_add(1);
        if self.sample_count >= Self::RESET_THRESHOLD {
            self.age();
        }
    }

    fn estimate(&self, hash: u64) -> u8 {
        let mut min_val = u8::MAX;
        for row in 0..4 {
            let idx = Self::row_index(hash, row);
            min_val = min_val.min(self.get_counter(row, idx));
        }
        let dk = u8::from(self.doorkeeper.contains(&hash));
        min_val.saturating_add(dk)
    }

    fn age(&mut self) {
        for row in &mut self.rows {
            for byte in row.iter_mut() {
                let lo = (*byte & 0x0f) >> 1;
                let hi = (*byte >> 4) >> 1;
                *byte = (hi << 4) | lo;
            }
        }
        self.doorkeeper.clear();
        self.sample_count = 0;
    }
}

#[derive(Clone)]
enum CoalesceOutcome {
    InFlight,
    Streaming(Arc<fill::Stream>),
    Committed,
    Bypass,
}

type Variants = HashMap<Arc<str>, (u64, Arc<CachedEntry>)>;
type OrderSlot = (Arc<str>, Arc<str>, u64);
type DiskKey = (u64, u64);

// Pack the three immutable strings in one allocation. Offsets are exact UTF-8
// byte boundaries from the source slices; no delimiter parsing is required.
#[derive(Clone)]
struct DiskNames {
    text: Arc<str>,
    primary_end: usize,
    upstream_end: usize,
}

impl DiskNames {
    fn primary(&self) -> &str {
        &self.text[..self.primary_end]
    }
    fn upstream(&self) -> &str {
        &self.text[self.primary_end..self.upstream_end]
    }
    fn stem(&self) -> &str {
        &self.text[self.upstream_end..]
    }
}

struct DiskRecord {
    names: DiskNames,
    tags: Box<[String]>,
    file_bytes: u64,
}

// One index, ordered by randomized primary-key hash then insertion sequence.
// Hashes only narrow the range: compare full keys and upstream before use.
// The sequence also identifies a particular revision across unlocked reads.
#[derive(Default)]
struct L2Index {
    hasher: RandomState,
    entries: BTreeMap<DiskKey, DiskRecord>,
    // Failed purges stay charged and retryable but must never be served.
    failed_unlinks: HashSet<DiskKey>,
}

impl L2Index {
    fn insert(&mut self, stem: impl AsRef<str>, entry: L2IndexEntry) -> DiskKey {
        let key = (self.hasher.hash_one(&entry.primary_key), entry.inserted_seq);
        let primary_end = entry.primary_key.len();
        let upstream_end = primary_end + entry.upstream_id.len();
        let text = [
            entry.primary_key.as_str(),
            entry.upstream_id.as_str(),
            stem.as_ref(),
        ]
        .concat();
        self.entries.insert(
            key,
            DiskRecord {
                names: DiskNames {
                    text: text.into(),
                    primary_end,
                    upstream_end,
                },
                tags: entry.tags.into_boxed_slice(),
                file_bytes: entry.file_bytes,
            },
        );
        key
    }

    fn variants<'a>(&'a self, primary: &'a str) -> impl Iterator<Item = (DiskKey, &'a DiskNames)> {
        let hash = self.hasher.hash_one(primary);
        self.entries
            .range((hash, 0)..=(hash, u64::MAX))
            .filter(move |(_, item)| item.names.primary() == primary)
            .map(|(key, item)| (*key, &item.names))
    }

    fn find(&self, primary: &str, stem: &str) -> Option<DiskKey> {
        self.variants(primary)
            .find(|(_, name)| name.stem() == stem)
            .map(|(k, _)| k)
    }

    /// Finds an existing L2 entry for `(primary, stem)`, falling back to any placeholder
    /// `failed_unlinks` entry sharing `stem` (e.g. an unreadable tombstoned file kept charged at
    /// startup) so replacement writes credit its bytes and retire the stale failure record.
    fn find_or_failed_stem(&self, primary: &str, stem: &str) -> Option<DiskKey> {
        self.find(primary, stem).or_else(|| {
            self.failed_unlinks.iter().copied().find(|key| {
                self.entries
                    .get(key)
                    .is_some_and(|r| r.names.stem() == stem)
            })
        })
    }
}

/// Indexed external-storage variant metadata: `(secondary_key, surrogate_tags)`.
type ExternalVariantEntry = (String, Box<[String]>);

struct L1Inner {
    /// Primary key -> secondary key -> `(l1_seq, entry)`.
    buckets: HashMap<Arc<str>, Variants>,
    /// Sequence-tagged eviction queue paired with W-TinyLFU frequency sampling.
    order: VecDeque<OrderSlot>,
    stale_bytes: usize,
    pending: HashMap<Arc<str>, u64>,
    disk_retired: bool,
    first_readable_seq: u64,
    /// W-TinyLFU 4-bit Count-Min Sketch + Doorkeeper.
    sketch: TinyLfuSketch,
    live_entries: usize,
    current_bytes: usize,
    l2_index: L2Index,
    l2_bytes: u64,
    /// Bounded secondary-key + tag index for external [`CacheStorage`] backends
    /// (`primary_key -> Vec<ExternalVariantEntry>`), capped at [`MAX_EXTERNAL_VARIANT_KEYS`].
    external_variants: HashMap<String, Vec<ExternalVariantEntry>>,
    external_variant_order: VecDeque<String>,
    /// Last observed [`ExternalStorageCoordinator`] epoch synchronized into this generation's L1.
    last_ext_epoch: u64,
}

impl L1Inner {
    // Allow one small stale record per live item inside its fixed allowance.
    // Rebuilding a full cache on every overwrite would serialize all readers.
    fn charged_bytes(&self) -> usize {
        self.current_bytes
            + self
                .stale_bytes
                .saturating_sub(self.live_entries.saturating_mul(64))
    }

    fn remove_variant(&mut self, pk: &str, sk: &str, queued: bool) -> Option<Arc<str>> {
        let variants = self.buckets.get_mut(pk)?;
        let (key, (seq, entry)) = variants.remove_entry(sk)?;
        self.live_entries -= 1;
        self.current_bytes -= entry.approx_bytes() + pk.len() + sk.len();
        if queued {
            if self.order.back().is_some_and(|(_, _, id)| *id == seq) {
                self.order.pop_back();
            } else {
                self.stale_bytes += size_of::<OrderSlot>() + pk.len() + sk.len();
            }
        }
        Some(key)
    }

    fn compact_order(&mut self, restore_sequence: bool) {
        self.order.retain(|(pk, sk, seq)| {
            self.buckets
                .get(pk)
                .and_then(|variants| variants.get(sk))
                .is_some_and(|(id, _)| id == seq)
        });
        if restore_sequence {
            self.order
                .make_contiguous()
                .sort_unstable_by_key(|(_, _, id)| *id);
        }
        self.stale_bytes = 0;
        if self.order.capacity() > self.live_entries.saturating_mul(4).saturating_add(64) {
            self.order.shrink_to_fit();
        }
    }

    fn remove_disk(&mut self, key: DiskKey) -> Option<(DiskKey, DiskRecord)> {
        let item = self.l2_index.entries.remove(&key)?;
        self.l2_index.failed_unlinks.remove(&key);
        self.l2_bytes -= item.file_bytes;
        Some((key, item))
    }

    /// Synchronizes this generation's local L1 and L2 readable boundary with a shared
    /// cross-generation external storage invalidation epoch. When another generation executes a
    /// purge or 304 eviction, clears stale local L1 buckets, external variant indices, pending L2
    /// commits, drains stale L2 disk entries for unlinking, and advances `first_readable_seq` so
    /// draining or replacement generations can never serve or re-promote invalidated L1/L2 data.
    fn sync_ext_epoch(
        &mut self,
        current_ext_epoch: u64,
        next_seq: u64,
    ) -> (bool, Vec<(DiskKey, DiskRecord)>) {
        if self.last_ext_epoch == current_ext_epoch {
            return (false, Vec::new());
        }
        self.buckets.clear();
        self.order.clear();
        self.stale_bytes = 0;
        self.live_entries = 0;
        self.current_bytes = 0;
        self.pending.clear();
        self.first_readable_seq = self.first_readable_seq.max(next_seq);
        self.external_variants.clear();
        self.external_variant_order.clear();
        self.last_ext_epoch = current_ext_epoch;
        let mut to_unlink = Vec::new();
        if !self.disk_retired {
            for (key, item) in std::mem::take(&mut self.l2_index.entries) {
                to_unlink.push((
                    key,
                    DiskRecord {
                        names: item.names,
                        tags: item.tags,
                        file_bytes: item.file_bytes,
                    },
                ));
            }
            self.l2_index.failed_unlinks.clear();
            self.l2_bytes = 0;
        }
        (true, to_unlink)
    }

    fn record_external_variant(
        &mut self,
        primary_key: &str,
        secondary_key: &str,
        tags: &[String],
        max_variants: usize,
    ) {
        if !self.external_variants.contains_key(primary_key) {
            while self.external_variants.len() >= MAX_EXTERNAL_VARIANT_KEYS {
                let Some(evict_pk) = self.external_variant_order.pop_front() else {
                    break;
                };
                self.external_variants.remove(&evict_pk);
            }
            self.external_variant_order
                .push_back(primary_key.to_owned());
        }
        let list = self
            .external_variants
            .entry(primary_key.to_owned())
            .or_default();
        if let Some(existing) = list.iter_mut().find(|(sk, _)| sk == secondary_key) {
            existing.1 = tags.to_vec().into_boxed_slice();
        } else {
            if list.len() >= max_variants.max(1) {
                list.remove(0);
            }
            list.push((secondary_key.to_owned(), tags.to_vec().into_boxed_slice()));
        }
    }
}

struct L2IndexEntry {
    primary_key: String,
    upstream_id: String,
    tags: Vec<String>,
    file_bytes: u64,
    inserted_seq: u64,
}

/// RFC 9111 L1 (memory) + L2 (disk) hierarchical HTTP cache with safe Collapsed Forwarding.
pub struct HierarchicalCache {
    /// Configured cache identifier.
    pub id: String,
    memory_max_bytes: usize,
    disk_dir: Option<PathBuf>,
    disk_max_bytes: u64,
    max_object_bytes: usize,
    collapsed_forwarding: bool,
    max_vary_variants: usize,
    l2_cipher: Option<Arc<ChaCha20Poly1305>>,
    /// Per-instance random hex prefix isolating encrypted L2 filenames across overlapping reload
    /// generations sharing `disk_dir`.
    instance_tag: String,
    /// Optional library-injected [`CacheStorage`] backend paired with a cross-generation fence.
    external_storage: Option<(Arc<dyn CacheStorage>, Arc<ExternalStorageCoordinator>)>,
    // Commit lock before state. Only publish/unlink and invalidation take
    // this lock. Reads and L1 hits never wait on filesystem work under state.
    disk_commit: Mutex<()>,
    state: Mutex<L1Inner>,
    inflight: Mutex<HashMap<String, watch::Receiver<CoalesceOutcome>>>,
    fill_slots: Arc<tokio::sync::Semaphore>,
    swr_inflight: Mutex<HashSet<String>>,
    purge_bus: Option<Arc<DurablePurgeBus>>,
    seq: AtomicU64,
    purge_epoch: AtomicU64,
}

impl HierarchicalCache {
    /// Initializes a new L1 (+ optional L2 disk) hierarchical cache, sweeping orphan `.tmp-*`
    /// files and either cleaning prior ephemeral encrypted files or indexing valid plaintext `GAP2`
    /// L2 entries on cold startup (M-3).
    pub fn new(spec: HierarchicalCacheSpec) -> Result<Self, Error> {
        Self::new_for_reload(spec, false)
    }

    /// Initializes a cache during cold startup (`share_dir_with_live_gen = false`) or atomic hot
    /// reload (`share_dir_with_live_gen = true`, preserving live generation L2 files untouched so
    /// a rejected or overlapping reload never disrupts an active generation).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn new_for_reload(
        spec: HierarchicalCacheSpec,
        share_dir_with_live_gen: bool,
    ) -> Result<Self, Error> {
        let purge_bus = spec
            .distributed_purge_dir
            .as_deref()
            .map(|dir| DurablePurgeBus::new(dir, spec.id.clone()))
            .transpose()?
            .map(Arc::new);
        if let Some(dir) = &spec.disk_dir {
            std::fs::create_dir_all(dir).map_err(|source| Error::Io {
                context: format!("creating L2 cache directory '{}'", dir.display()),
                source,
            })?;
        }
        let (l2_cipher, instance_tag, persistent_encrypted_l2) =
            if spec.encrypt_l2_at_rest && spec.disk_dir.is_some() {
                if let Some(key_path) = &spec.l2_key_file {
                    let key = load_persistent_l2_key(key_path)?;
                    let tag = derive_l2_key_tag(&key);
                    (
                        Some(Arc::new(ChaCha20Poly1305::new((&*key).into()))),
                        tag,
                        true,
                    )
                } else {
                    let mut tag_bytes = [0u8; 8];
                    fill_os_random(&mut tag_bytes)?;
                    let mut tag = String::with_capacity(16);
                    for b in tag_bytes {
                        use core::fmt::Write as _;
                        let _ = write!(tag, "{b:02x}");
                    }
                    let mut key = Zeroizing::new([0u8; 32]);
                    fill_os_random(key.as_mut())?;
                    (
                        Some(Arc::new(ChaCha20Poly1305::new((&*key).into()))),
                        tag,
                        false,
                    )
                }
            } else {
                let mut tag_bytes = [0u8; 8];
                fill_os_random(&mut tag_bytes)?;
                let mut tag = String::with_capacity(16);
                for b in tag_bytes {
                    use core::fmt::Write as _;
                    let _ = write!(tag, "{b:02x}");
                }
                (None, tag, false)
            };

        let mut l2_index = L2Index::default();
        let mut l2_bytes = 0u64;
        let mut init_seq = 1u64;
        let expected_enc_prefix = format!("enc-{instance_tag}-");

        if !share_dir_with_live_gen
            && let Some(dir) = &spec.disk_dir
            && let Ok(read_dir) = std::fs::read_dir(dir)
        {
            let entries: Vec<_> = read_dir.flatten().collect();
            let mut tombstoned = HashSet::new();
            for entry in &entries {
                let path = entry.path();
                let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if fname.starts_with(".tmp-") {
                    let _ = std::fs::remove_file(&path);
                } else if let Some(stem) = fname.strip_suffix(".purged") {
                    tombstoned.insert(stem.to_owned());
                }
            }
            for entry in entries {
                let path = entry.path();
                let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if let Some(stem) = fname.strip_suffix(".cache") {
                    if tombstoned.contains(stem) {
                        // Persistently invalidated before restart: never re-index as readable.
                        // If removal still fails on startup, keep it hidden, charged to
                        // `l2_bytes`, and recorded in `failed_unlinks` for subsequent retry.
                        let removed = match std::fs::remove_file(&path) {
                            Ok(()) => true,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                            Err(err) => {
                                tracing::warn!(
                                    cache = %spec.id,
                                    stem = %stem,
                                    error = %err,
                                    "failed to remove tombstoned L2 file on startup; keeping hidden and charged"
                                );
                                let file_bytes = std::fs::metadata(&path).map_or(0, |m| m.len());
                                let (pk, up, tags) =
                                    read_l2_meta_from_path(&path, stem, l2_cipher.as_deref())
                                        .map_or_else(
                                            || {
                                                (
                                                    format!("__tombstoned__/{stem}"),
                                                    String::new(),
                                                    Vec::new(),
                                                )
                                            },
                                            |(meta, _)| {
                                                (meta.primary_key, meta.upstream_id, meta.tags)
                                            },
                                        );
                                let key = l2_index.insert(
                                    stem,
                                    L2IndexEntry {
                                        primary_key: pk,
                                        upstream_id: up,
                                        tags,
                                        file_bytes,
                                        inserted_seq: init_seq,
                                    },
                                );
                                l2_index.failed_unlinks.insert(key);
                                l2_bytes = l2_bytes.saturating_add(file_bytes);
                                init_seq += 1;
                                false
                            }
                        };
                        if removed {
                            let _ = std::fs::remove_file(dir.join(format!("{stem}.purged")));
                            tombstoned.remove(stem);
                        }
                        continue;
                    }
                    if l2_cipher.is_some() {
                        if persistent_encrypted_l2
                            && stem.starts_with(&expected_enc_prefix)
                            && let Some((meta, file_bytes)) =
                                read_l2_meta_from_path(&path, stem, l2_cipher.as_deref())
                        {
                            if l2_bytes.saturating_add(file_bytes) <= spec.disk_max_bytes {
                                l2_index.insert(
                                    stem,
                                    L2IndexEntry {
                                        primary_key: meta.primary_key,
                                        upstream_id: meta.upstream_id,
                                        tags: meta.tags,
                                        file_bytes,
                                        inserted_seq: init_seq,
                                    },
                                );
                                l2_bytes = l2_bytes.saturating_add(file_bytes);
                                init_seq += 1;
                            } else {
                                let _ = std::fs::remove_file(&path);
                            }
                        } else {
                            // Ephemeral L2 key rotates on cold restart, or file belongs to a
                            // rotated/corrupted key: delete orphans so `disk_max_bytes` holds (M-3).
                            let _ = std::fs::remove_file(&path);
                        }
                    } else if !stem.starts_with("enc-")
                        && let Some((meta, file_bytes)) = read_l2_meta_from_path(&path, stem, None)
                    {
                        if l2_bytes.saturating_add(file_bytes) <= spec.disk_max_bytes {
                            l2_index.insert(
                                stem,
                                L2IndexEntry {
                                    primary_key: meta.primary_key,
                                    upstream_id: meta.upstream_id,
                                    tags: meta.tags,
                                    file_bytes,
                                    inserted_seq: init_seq,
                                },
                            );
                            l2_bytes = l2_bytes.saturating_add(file_bytes);
                            init_seq += 1;
                        } else {
                            let _ = std::fs::remove_file(&path);
                        }
                    } else {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
            for orphan_stem in tombstoned {
                if matches!(
                    std::fs::symlink_metadata(dir.join(format!("{orphan_stem}.cache"))),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                ) {
                    let _ = std::fs::remove_file(dir.join(format!("{orphan_stem}.purged")));
                }
            }
        }

        Ok(Self {
            id: spec.id,
            memory_max_bytes: spec.memory_max_bytes.max(4096),
            disk_dir: spec.disk_dir,
            disk_max_bytes: spec.disk_max_bytes,
            max_object_bytes: spec.max_object_bytes.max(1024),
            collapsed_forwarding: spec.collapsed_forwarding,
            max_vary_variants: spec.max_vary_variants.clamp(1, 32),
            l2_cipher,
            instance_tag,
            external_storage: None,
            disk_commit: Mutex::new(()),
            state: Mutex::new(L1Inner {
                buckets: HashMap::new(),
                order: VecDeque::new(),
                stale_bytes: 0,
                pending: HashMap::new(),
                disk_retired: false,
                first_readable_seq: 0,
                sketch: TinyLfuSketch::new(),
                live_entries: 0,
                current_bytes: 0,
                l2_index,
                l2_bytes,
                external_variants: HashMap::new(),
                external_variant_order: VecDeque::new(),
                last_ext_epoch: 0,
            }),
            inflight: Mutex::new(HashMap::new()),
            fill_slots: Arc::new(tokio::sync::Semaphore::new(fill::MAX_FILLS)),
            swr_inflight: Mutex::new(HashSet::new()),
            purge_bus,
            seq: AtomicU64::new(init_seq),
            purge_epoch: AtomicU64::new(1),
        })
    }

    /// Attaches a custom [`CacheStorage`] backend (injected via
    /// [`crate::ServerBuilder::with_cache_storage`]) consulted on L1 misses and mirrored on puts
    /// and purges.
    #[must_use]
    pub fn with_external_storage(mut self, storage: Arc<dyn CacheStorage>) -> Self {
        self.external_storage = Some((storage, Arc::new(ExternalStorageCoordinator::new())));
        self
    }

    #[must_use]
    pub(crate) fn with_external_storage_coordinated(
        mut self,
        storage: Arc<dyn CacheStorage>,
        coord: Arc<ExternalStorageCoordinator>,
    ) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.last_ext_epoch = coord.current_epoch();
        }
        self.external_storage = Some((storage, coord));
        self
    }

    /// Marks this cache instance as the active generation on its shared external coordinator so
    /// purges triggered on draining prior generations immediately clear and unlink this
    /// generation's L1 and L2 disk files as well.
    pub(crate) fn register_as_active_external(self: &Arc<Self>) {
        if let Some((_, coord)) = &self.external_storage {
            coord.register_active(self);
        }
    }

    fn current_ext_epoch(&self) -> u64 {
        self.external_storage
            .as_ref()
            .map_or(0, |(_, coord)| coord.current_epoch())
    }

    fn sync_state_ext_epoch(
        &self,
        guard: &mut L1Inner,
        target_ext_epoch: u64,
    ) -> (bool, Vec<(DiskKey, DiskRecord)>) {
        if guard.last_ext_epoch == target_ext_epoch {
            return (false, Vec::new());
        }
        let cutoff = self.seq.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        guard.sync_ext_epoch(target_ext_epoch, cutoff)
    }

    /// Synchronizes local L1/L2 state with `target_ext_epoch` and immediately unlinks any stale
    /// L2 disk files under `disk_commit`. Caller MUST already hold `coord.lock`.
    fn sync_ext_epoch_and_unlink_locked(&self, target_ext_epoch: u64) -> bool {
        let needs_sync = self
            .state
            .lock()
            .is_ok_and(|g| g.last_ext_epoch != target_ext_epoch);
        if !needs_sync {
            return false;
        }
        let Ok(_commit) = self.disk_commit.lock() else {
            return false;
        };
        let (changed, to_unlink) = {
            let Ok(mut guard) = self.state.lock() else {
                return false;
            };
            let res = self.sync_state_ext_epoch(&mut guard, target_ext_epoch);
            if res.0 {
                self.purge_epoch.fetch_add(1, Ordering::AcqRel);
            }
            res
        };
        if let Some(dir) = &self.disk_dir {
            for (key, item) in to_unlink {
                self.unlink_disk(dir, key, item);
            }
        }
        changed
    }

    /// Unlocked entry point for read paths: fast-checks `coord.current_epoch()`, and ONLY on
    /// mismatch acquires `coord.lock` and re-reads the settled epoch so a concurrent targeted
    /// purge (`purge_local_locked`) can finish updating `last_ext_epoch` without causing a
    /// spurious full L1/L2 wipe of unrelated keys.
    fn sync_ext_epoch_and_unlink(&self) -> bool {
        let Some((_, coord)) = &self.external_storage else {
            return false;
        };
        let observed = coord.current_epoch();
        if self
            .state
            .lock()
            .is_ok_and(|g| g.last_ext_epoch == observed)
        {
            return false;
        }
        let Ok(_ext_lock) = coord.acquire_lock() else {
            return false;
        };
        let settled = coord.current_epoch();
        self.sync_ext_epoch_and_unlink_locked(settled)
    }

    fn l2_file_stem(&self, hash: &str) -> String {
        if self.l2_cipher.is_some() {
            format!("enc-{}-{hash}", self.instance_tag)
        } else {
            hash.to_string()
        }
    }

    /// Executes an HTTP request through the L1/L2 cache layer, invoking `fetch_upstream` on miss
    /// or revalidation and returning a streaming-capable [`GateBody`] with `X-Cache` telemetry.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn handle_cached_request<F, Fut>(
        self: &Arc<Self>,
        upstream_id: &str,
        scheme: &str,
        authority: &str,
        public_path: &str,
        req: Request<RequestBody>,
        shutdown: watch::Receiver<bool>,
        fetch_upstream: F,
    ) -> Response<GateBody>
    where
        F: Fn(Request<RequestBody>) -> Fut + Send + Sync,
        Fut: Future<Output = Response<GateBody>> + Send + 'static,
    {
        self.handle_cached_request_with_rules(
            upstream_id,
            scheme,
            authority,
            public_path,
            None,
            &RouteCacheRules::default(),
            req,
            shutdown,
            fetch_upstream,
        )
        .await
    }

    /// Executes an HTTP request through the L1/L2 cache layer with explicit per-route
    /// [`RouteCacheRules`] (`proxy_cache_valid`, `bypass_headers`, `no_cache_headers`, custom
    /// primary key).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn handle_cached_request_with_rules<F, Fut>(
        self: &Arc<Self>,
        upstream_id: &str,
        scheme: &str,
        authority: &str,
        public_path: &str,
        custom_primary_key: Option<String>,
        rules: &RouteCacheRules,
        mut req: Request<RequestBody>,
        shutdown: watch::Receiver<bool>,
        fetch_upstream: F,
    ) -> Response<GateBody>
    where
        F: Fn(Request<RequestBody>) -> Fut + Send + Sync,
        Fut: Future<Output = Response<GateBody>> + Send + 'static,
    {
        let method = req.method().clone();
        // Always namespace custom `key_template` beneath `{scheme}://{authority}` so a custom
        // cache key can NEVER collapse distinct schemes or authorities (H4).
        let primary_key = match custom_primary_key.filter(|k| !k.is_empty()) {
            Some(custom) => format!("{scheme}://{authority}|{custom}"),
            None => build_primary_key(scheme, authority, public_path, req.uri().query()),
        };

        // Only GET and HEAD are cacheable under RFC 9111; non-error responses to unsafe methods
        // MUST invalidate matching cached target URIs (RFC 9111 §4.4).
        if method != Method::GET && method != Method::HEAD {
            let mut resp = fetch_upstream(req).await;
            if resp.status().is_success() || resp.status().is_redirection() {
                self.invalidate_uri(primary_key).await;
                // Also invalidate same-origin relative `Location` / `Content-Location` targets.
                for hdr_name in [LOCATION, http::header::CONTENT_LOCATION] {
                    if let Some(val) = resp.headers().get(&hdr_name).and_then(|v| v.to_str().ok())
                        && val.starts_with('/')
                    {
                        let target_key = format!("{scheme}://{authority}{val}");
                        self.invalidate_uri(target_key).await;
                    }
                }
            }
            insert_x_cache(&mut resp, "BYPASS");
            return resp;
        }
        // RFC 9110 / RFC 6455: protocol Upgrade requests (such as WebSocket handshakes) must
        // never be served from or stored in a shared HTTP cache, even if upstream replies non-101.
        if req.headers().contains_key(UPGRADE) {
            let mut resp = fetch_upstream(req).await;
            insert_x_cache(&mut resp, "BYPASS");
            return resp;
        }

        let hook_policy = req
            .extensions()
            .get::<CachePolicyDecision>()
            .copied()
            .unwrap_or(CachePolicyDecision::Default);
        let effective_rules: std::borrow::Cow<'_, RouteCacheRules> =
            if let CachePolicyDecision::OverrideTtlSecs(ttl) = hook_policy {
                let mut r = rules.clone();
                r.valid_statuses.insert("200".to_string(), ttl);
                std::borrow::Cow::Owned(r)
            } else {
                std::borrow::Cow::Borrowed(rules)
            };
        let rules = effective_rules.as_ref();

        let req_cc = parse_cache_control(req.headers());
        let bypass_lookup =
            hook_policy == CachePolicyDecision::Bypass || rules.should_bypass(req.headers());
        let disable_store = matches!(
            hook_policy,
            CachePolicyDecision::Bypass | CachePolicyDecision::NoStore
        ) || rules.should_not_store(req.headers());
        if req_cc.no_store || (bypass_lookup && disable_store) || !self.distributed_ready().await {
            let mut resp = fetch_upstream(req).await;
            insert_x_cache(&mut resp, "BYPASS");
            return resp;
        }

        let has_authorization = req.headers().contains_key(AUTHORIZATION)
            || req.extensions().get::<RouteAuthenticated>().is_some();
        if req.extensions().get::<ShieldRoute>().is_some()
            && (has_authorization || req.headers().contains_key("cookie"))
        {
            let mut resp = fetch_upstream(req).await;
            insert_x_cache(&mut resp, "BYPASS");
            return resp;
        }
        let shield = !has_authorization
            && !bypass_lookup
            && !disable_store
            && !req_cc.no_cache
            && !req.headers().contains_key("cookie")
            && !req.headers().contains_key(RANGE);
        let now_secs = unix_now_secs();
        let _ = self.sync_ext_epoch_and_unlink();
        let start_epoch = self.purge_epoch.load(Ordering::Acquire);
        let start_ext_epoch = self.current_ext_epoch();

        // 1. Check L1 / L2 cache (skipping fresh hit if client sent `Cache-Control: no-cache`
        //    or matched `cache_rules.bypass_headers`).
        if !req_cc.no_cache
            && !bypass_lookup
            && let Some(entry) = self
                .lookup_matching_variant_async(upstream_id, &primary_key, req.headers())
                .await
        {
            let effective_freshness = if entry.satisfies_request(req_cc.max_age, now_secs) {
                entry.freshness(now_secs)
            } else {
                FreshnessState::Expired
            };
            match effective_freshness {
                FreshnessState::Fresh => {
                    return serve_cached_entry(&entry, &method, req.headers(), now_secs, "HIT");
                }
                FreshnessState::StaleWhileRevalidate => {
                    // Never trigger background SWR from an authenticated request (C-2) and
                    // deduplicate concurrent SWR fetches per variant key (M-2).
                    let swr_key = format!("{primary_key}|{}", entry.secondary_key);
                    if !has_authorization && !disable_store && self.try_claim_swr(&swr_key) {
                        let cache_bg = Arc::clone(self);
                        let up_id_bg = upstream_id.to_string();
                        let pkey_bg = primary_key.clone();
                        let entry_bg = Arc::clone(&entry);
                        let hdrs_bg = req.headers().clone();
                        let uri_bg = req.uri().clone();
                        let rules_bg = rules.clone();
                        let mut bg_req = build_revalidation_request(
                            &uri_bg,
                            &hdrs_bg,
                            req.extensions().get::<ProxyHeaderOverrides>(),
                            &entry_bg,
                            normalize_accept_encoding(req.headers()),
                        );
                        let req_started = now_secs;
                        let bg_epoch = start_epoch;
                        let bg_ext_epoch = start_ext_epoch;
                        let bg_shutdown = shutdown.clone();
                        if shield {
                            bg_req.extensions_mut().insert(ShieldFetch);
                        }
                        let fut = fetch_upstream(bg_req);
                        tokio::spawn(async move {
                            let _swr_guard = SwrInflightGuard {
                                cache: Arc::clone(&cache_bg),
                                key: swr_key,
                            };
                            let resp = fut.await;
                            cache_bg
                                .process_revalidation_background(
                                    &up_id_bg,
                                    &pkey_bg,
                                    &entry_bg,
                                    &hdrs_bg,
                                    &rules_bg,
                                    resp,
                                    req_started,
                                    bg_epoch,
                                    bg_ext_epoch,
                                    bg_shutdown,
                                )
                                .await;
                        });
                    }
                    return serve_cached_entry(&entry, &method, req.headers(), now_secs, "STALE");
                }
                FreshnessState::StaleIfErrorOnly | FreshnessState::Expired => {
                    // Synchronous conditional revalidation (`If-None-Match` / `If-Modified-Since`).
                    let mut reval_req = build_revalidation_request(
                        req.uri(),
                        req.headers(),
                        req.extensions().get::<ProxyHeaderOverrides>(),
                        &entry,
                        normalize_accept_encoding(req.headers()),
                    );
                    if shield {
                        reval_req.extensions_mut().insert(ShieldFetch);
                    }
                    let reval_started = unix_now_secs();
                    let mut upstream_resp = fetch_upstream(reval_req).await;
                    let reval_received = unix_now_secs();
                    if upstream_resp.status() == StatusCode::NOT_MODIFIED {
                        let do_not_cache = upstream_resp
                            .extensions_mut()
                            .remove::<DoNotCacheResponse>()
                            .is_some();
                        let post_snap = upstream_resp
                            .extensions_mut()
                            .remove::<PostFilterRequestSnapshot>();
                        let reval_has_auth = has_authorization
                            || post_snap.as_ref().is_some_and(|s| s.has_authorization);
                        let merged_opt = if do_not_cache {
                            None
                        } else {
                            merge_304_entry(
                                &entry,
                                upstream_resp.headers(),
                                req.headers(),
                                reval_has_auth,
                                self.max_object_bytes,
                                rules,
                                reval_started,
                                reval_received,
                            )
                            .filter(|merged| {
                                post_snap.as_ref().is_none_or(|post| {
                                    build_secondary_key(
                                        upstream_id,
                                        &merged.vary_headers,
                                        &post.headers,
                                    ) == merged.secondary_key
                                })
                            })
                        };
                        if let Some(merged) = merged_opt {
                            let merged_arc = Arc::new(merged);
                            if !disable_store {
                                self.put_async_fenced(
                                    primary_key.clone(),
                                    merged_arc.secondary_key.clone(),
                                    Arc::clone(&merged_arc),
                                    start_epoch,
                                    start_ext_epoch,
                                )
                                .await;
                            }
                            return serve_cached_entry(
                                &merged_arc,
                                &method,
                                req.headers(),
                                reval_received,
                                "REVALIDATED",
                            );
                        }
                        // 304 marked the response non-cacheable (`private` / `no-store` / `Vary: *`):
                        // evict stale entry and return a fresh direct fetch (H-3).
                        self.evict_variant(&primary_key, &entry.secondary_key);
                        let normalized_ae = normalize_accept_encoding(req.headers());
                        rewrite_normalized_accept_encoding(req.headers_mut(), normalized_ae);
                        let mut direct = fetch_upstream(req).await;
                        insert_x_cache(&mut direct, "BYPASS");
                        return direct;
                    }
                    if (upstream_resp.status().is_server_error()
                        || upstream_resp
                            .extensions()
                            .get::<DoNotCacheResponse>()
                            .is_some())
                        && entry.freshness(now_secs) == FreshnessState::StaleIfErrorOnly
                    {
                        return serve_cached_entry(
                            &entry,
                            &method,
                            req.headers(),
                            now_secs,
                            "STALE",
                        );
                    }
                    if disable_store {
                        let mut direct = upstream_resp;
                        insert_x_cache(&mut direct, "BYPASS");
                        return direct;
                    }
                    return self.tee_or_bypass(
                        upstream_id.to_string(),
                        primary_key,
                        &method,
                        req.headers(),
                        has_authorization,
                        rules,
                        upstream_resp,
                        None,
                        reval_started,
                        start_epoch,
                        start_ext_epoch,
                        shutdown,
                    );
                }
            }
        }

        let normalized_ae = normalize_accept_encoding(req.headers());
        // 2. Rewrite the request sent to the origin. A fresh hit above only
        // borrows the original headers, and a bypass needs no saved copy.
        if method == Method::HEAD || disable_store {
            rewrite_normalized_accept_encoding(req.headers_mut(), normalized_ae);
            let mut resp = fetch_upstream(req).await;
            insert_x_cache(&mut resp, "BYPASS");
            return resp;
        }
        let req_headers_snapshot = req.headers().clone();
        rewrite_normalized_accept_encoding(req.headers_mut(), normalized_ae);

        // 3. `GET` cache miss: non-shared-safe Collapsed Forwarding (F-12).
        let leader_guard = if self.collapsed_forwarding && !has_authorization && !bypass_lookup {
            let coalesce_key = format!("{upstream_id}|{primary_key}|ae={normalized_ae}");
            match self.enter_coalesce(&coalesce_key) {
                CoalesceRole::Leader(tx) => Some(OwnedCoalesceGuard {
                    cache: Arc::clone(self),
                    key: coalesce_key,
                    tx: Some(tx),
                }),
                CoalesceRole::Follower(mut rx) => {
                    // Wait for leader to either commit a cacheable response OR signal `Bypass`
                    // (the instant upstream sends `private`/`no-store`/`Set-Cookie`/`Vary: *`).
                    let outcome = loop {
                        let cur = rx.borrow_and_update().clone();
                        match cur {
                            CoalesceOutcome::InFlight => {}
                            CoalesceOutcome::Streaming(stream) => {
                                if rules.streaming_fill
                                    && let Some(response) = stream.subscribe(
                                        self,
                                        upstream_id,
                                        &primary_key,
                                        &req_headers_snapshot,
                                        shutdown.clone(),
                                    )
                                {
                                    return response;
                                }
                                if rules.streaming_fill {
                                    break CoalesceOutcome::Bypass;
                                }
                            }
                            terminal => break terminal,
                        }
                        if rx.changed().await.is_err() {
                            break CoalesceOutcome::Bypass;
                        }
                    };
                    if matches!(outcome, CoalesceOutcome::Committed)
                        && self.distributed_ready().await
                    {
                        let follow_now = unix_now_secs();
                        if let Some(entry) = self
                            .lookup_matching_variant_async(
                                upstream_id,
                                &primary_key,
                                &req_headers_snapshot,
                            )
                            .await
                            && entry.freshness(follow_now) == FreshnessState::Fresh
                            && entry.satisfies_request(req_cc.max_age, follow_now)
                        {
                            return serve_cached_entry(
                                &entry,
                                &method,
                                &req_headers_snapshot,
                                follow_now,
                                "HIT",
                            );
                        }
                        // Non-Accept-Encoding `Vary` miss or stale/request-max-age mismatch:
                        // fetch and cache this distinct secondary variant cleanly (M-2).
                        let f_started = unix_now_secs();
                        let f_epoch = self.purge_epoch.load(Ordering::Acquire);
                        let f_ext_epoch = self.current_ext_epoch();
                        if shield {
                            req.extensions_mut().insert(ShieldFetch);
                        }
                        let upstream_resp = fetch_upstream(req).await;
                        return self.tee_or_bypass(
                            upstream_id.to_string(),
                            primary_key,
                            &method,
                            &req_headers_snapshot,
                            has_authorization,
                            rules,
                            upstream_resp,
                            None,
                            f_started,
                            f_epoch,
                            f_ext_epoch,
                            shutdown,
                        );
                    }
                    // Non-cacheable or leader error: follower MUST fetch its own independent
                    // response (never sharing a private response!).
                    let mut resp = fetch_upstream(req).await;
                    insert_x_cache(&mut resp, "BYPASS");
                    return resp;
                }
            }
        } else {
            None
        };

        if shield {
            req.extensions_mut().insert(ShieldFetch);
        }
        let fetch_started = unix_now_secs();
        let upstream_resp = fetch_upstream(req).await;
        // Move `OwnedCoalesceGuard` directly into `tee_or_bypass` (no `mem::forget`!) so Drop
        // ALWAYS cleans up `self.inflight` even on panic or runtime abort (M-2).
        let mut resp = self.tee_or_bypass(
            upstream_id.to_string(),
            primary_key,
            &method,
            &req_headers_snapshot,
            has_authorization,
            rules,
            upstream_resp,
            leader_guard,
            fetch_started,
            start_epoch,
            start_ext_epoch,
            shutdown,
        );
        if bypass_lookup {
            insert_x_cache(&mut resp, "BYPASS");
        }
        resp
    }

    fn try_claim_swr(&self, key: &str) -> bool {
        if let Ok(mut set) = self.swr_inflight.lock() {
            return set.insert(key.to_string());
        }
        false
    }

    fn enter_coalesce(&self, key: &str) -> CoalesceRole {
        if let Ok(mut map) = self.inflight.lock() {
            if let Some(rx) = map.get(key) {
                return CoalesceRole::Follower(rx.clone());
            }
            let (tx, rx) = watch::channel(CoalesceOutcome::InFlight);
            map.insert(key.to_string(), rx);
            return CoalesceRole::Leader(tx);
        }
        let (tx, _) = watch::channel(CoalesceOutcome::InFlight);
        CoalesceRole::Leader(tx)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn tee_or_bypass(
        self: &Arc<Self>,
        upstream_id: String,
        primary_key: String,
        client_method: &Method,
        req_headers: &HeaderMap,
        has_authorization: bool,
        rules: &RouteCacheRules,
        mut upstream_resp: Response<GateBody>,
        mut coalesce_guard: Option<OwnedCoalesceGuard>,
        req_started_secs: u64,
        start_epoch: u64,
        start_ext_epoch: u64,
        mut shutdown: watch::Receiver<bool>,
    ) -> Response<GateBody> {
        let resp_received_secs = unix_now_secs();
        let initial_age_secs = compute_initial_age_secs(
            upstream_resp.headers(),
            req_started_secs,
            resp_received_secs,
        );
        let do_not_cache = upstream_resp
            .extensions_mut()
            .remove::<DoNotCacheResponse>()
            .is_some();
        let post_snap = upstream_resp
            .extensions_mut()
            .remove::<PostFilterRequestSnapshot>();
        let effective_has_auth =
            has_authorization || post_snap.as_ref().is_some_and(|s| s.has_authorization);
        let policy_opt = if do_not_cache {
            None
        } else {
            evaluate_response_cacheability(
                upstream_resp.status(),
                upstream_resp.headers(),
                effective_has_auth,
                self.max_object_bytes,
                rules,
            )
            .filter(|policy| {
                // If `upstream_request_filter` or `proxy_set_header` modified any header
                // referenced by origin `Vary`, storing under client headers would misclassify
                // variants on future lookups; bypass!
                post_snap.as_ref().is_none_or(|post| {
                    build_secondary_key(&upstream_id, &policy.vary_headers, &post.headers)
                        == build_secondary_key(&upstream_id, &policy.vary_headers, req_headers)
                })
            })
        };
        let Some(policy) = policy_opt else {
            // Non-cacheable (`private`, `no-store`, `Set-Cookie`, `Vary: *`, post-filter Auth/Vary):
            // immediately notify any waiting Collapsed Forwarding followers to bypass independently!
            if let Some(mut guard) = coalesce_guard.take() {
                guard.finish(CoalesceOutcome::Bypass);
            }
            insert_x_cache(&mut upstream_resp, "BYPASS");
            if *client_method == Method::HEAD {
                let (parts, _) = upstream_resp.into_parts();
                return Response::from_parts(parts, GateBody::empty());
            }
            return upstream_resp;
        };

        let secondary_key = build_secondary_key(&upstream_id, &policy.vary_headers, req_headers);
        let (parts, body) = upstream_resp.into_parts();
        let mut clean_headers = HeaderMap::with_capacity(parts.headers.len());
        copy_end_to_end_headers(&parts.headers, &mut clean_headers, false);
        let serialized_headers: Vec<(String, Vec<u8>)> = clean_headers
            .iter()
            .filter(|(n, _)| !n.as_str().eq_ignore_ascii_case("x-cache"))
            .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
            .collect();

        let max_obj = self.max_object_bytes;
        let cache = Arc::clone(self);
        let is_head_client = *client_method == Method::HEAD;

        if is_head_client {
            // Drain/tee the upstream GET body in the background to refresh the cache while
            // returning an empty body immediately to the `HEAD` client (C-1).
            tokio::spawn(async move {
                let mut coalesce_guard = coalesce_guard;
                let mut body = body;
                let mut tee_buf = Vec::new();
                let mut exceeded = false;
                let mut clean_eof = false;
                loop {
                    tokio::select! {
                        biased;
                        () = wait_shutdown(&mut shutdown) => break,
                        frame_res = body.frame() => {
                            match frame_res {
                                Some(Ok(frame)) => {
                                    if has_non_ok_grpc_trailer(&frame) {
                                        exceeded = true;
                                        tee_buf = Vec::new();
                                    }
                                    if let Some(data) = frame.data_ref() && !exceeded {
                                        if tee_buf.len().saturating_add(data.len()) <= max_obj {
                                            tee_buf.extend_from_slice(data);
                                        } else {
                                            exceeded = true;
                                            tee_buf = Vec::new();
                                        }
                                    }
                                }
                                Some(Err(_)) => break,
                                None => {
                                    clean_eof = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if clean_eof && !exceeded {
                    let entry = Arc::new(CachedEntry {
                        primary_key: primary_key.clone(),
                        secondary_key: secondary_key.clone(),
                        upstream_id,
                        status: parts.status.as_u16(),
                        headers: serialized_headers,
                        body: tee_buf,
                        stored_at_secs: resp_received_secs,
                        initial_age_secs,
                        max_age_secs: policy.max_age_secs,
                        stale_while_revalidate_secs: policy.stale_while_revalidate_secs,
                        stale_if_error_secs: policy.stale_if_error_secs,
                        must_revalidate: policy.must_revalidate,
                        vary_headers: policy.vary_headers,
                        etag: policy.etag,
                        last_modified: policy.last_modified,
                        tags: policy.tags,
                    });
                    cache
                        .put_async_fenced(
                            primary_key,
                            secondary_key,
                            entry,
                            start_epoch,
                            start_ext_epoch,
                        )
                        .await;
                    if let Some(mut g) = coalesce_guard.take() {
                        g.finish(CoalesceOutcome::Committed);
                    }
                }
            });
            let mut resp = Response::new(GateBody::empty());
            *resp.status_mut() = parts.status;
            *resp.headers_mut() = clean_headers;
            insert_x_cache(&mut resp, "MISS");
            return resp;
        }

        let mut live = None;
        if rules.streaming_fill
            && parts.status == StatusCode::OK
            && !effective_has_auth
            && !req_headers.contains_key("cookie")
            && !req_headers.contains_key(RANGE)
            && let Some(tx) = coalesce_guard.as_ref().and_then(|guard| guard.tx.as_ref())
            && let Some((writer, stream)) = fill::Writer::start(
                self,
                &clean_headers,
                &upstream_id,
                &primary_key,
                &secondary_key,
                &policy,
                resp_received_secs,
                initial_age_secs,
                (start_epoch, start_ext_epoch),
            )
        {
            tx.send_replace(CoalesceOutcome::Streaming(stream));
            live = Some(writer);
        }

        let (pipe, downstream) = ResponsePipe::channel();
        tokio::spawn(async move {
            let mut coalesce_guard = coalesce_guard;
            let mut body = body;
            let mut tee_buf = Vec::new();
            let mut exceeded = false;
            let transfer = async {
                loop {
                    let slot = pipe.reserve().await?;
                    let Some(frame) = body.frame().await else {
                        return Ok(());
                    };
                    let frame = frame?;
                    if let Some(writer) = &live
                        && frame.data_ref().is_none_or(|chunk| !writer.append(chunk))
                    {
                        // Dropping the writer signals an error to followers.
                        live = None;
                        exceeded = true;
                        tee_buf = Vec::new();
                    }
                    if has_non_ok_grpc_trailer(&frame) {
                        exceeded = true;
                        tee_buf = Vec::new();
                    }
                    if let Some(data) = frame.data_ref()
                        && !exceeded
                    {
                        if tee_buf.len().saturating_add(data.len()) <= max_obj {
                            tee_buf.extend_from_slice(data);
                        } else {
                            exceeded = true;
                            tee_buf = Vec::new();
                        }
                    }
                    slot.send(Ok(frame));
                }
            };
            let clean_eof = pipe.forward(&mut shutdown, transfer).await;
            drop(body);

            if clean_eof && !exceeded && live.is_none_or(fill::Writer::finish) {
                let entry = Arc::new(CachedEntry {
                    primary_key: primary_key.clone(),
                    secondary_key: secondary_key.clone(),
                    upstream_id,
                    status: parts.status.as_u16(),
                    headers: serialized_headers,
                    body: tee_buf,
                    stored_at_secs: resp_received_secs,
                    initial_age_secs,
                    max_age_secs: policy.max_age_secs,
                    stale_while_revalidate_secs: policy.stale_while_revalidate_secs,
                    stale_if_error_secs: policy.stale_if_error_secs,
                    must_revalidate: policy.must_revalidate,
                    vary_headers: policy.vary_headers,
                    etag: policy.etag,
                    last_modified: policy.last_modified,
                    tags: policy.tags,
                });
                cache
                    .put_async_fenced(
                        primary_key,
                        secondary_key,
                        entry,
                        start_epoch,
                        start_ext_epoch,
                    )
                    .await;
                if let Some(mut g) = coalesce_guard.take() {
                    g.finish(CoalesceOutcome::Committed);
                }
            } else if let Some(mut g) = coalesce_guard.take() {
                g.finish(CoalesceOutcome::Bypass);
            }
        });

        let mut resp = Response::new(downstream);
        *resp.status_mut() = parts.status;
        *resp.headers_mut() = clean_headers;
        insert_x_cache(&mut resp, "MISS");
        resp
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn process_revalidation_background(
        self: &Arc<Self>,
        upstream_id: &str,
        primary_key: &str,
        old_entry: &CachedEntry,
        req_headers: &HeaderMap,
        rules: &RouteCacheRules,
        mut resp: Response<GateBody>,
        req_started_secs: u64,
        start_epoch: u64,
        start_ext_epoch: u64,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let now_secs = unix_now_secs();
        if resp
            .extensions_mut()
            .remove::<DoNotCacheResponse>()
            .is_some()
        {
            return;
        }
        let post_snap = resp.extensions_mut().remove::<PostFilterRequestSnapshot>();
        let has_auth = req_headers.contains_key(AUTHORIZATION)
            || post_snap.as_ref().is_some_and(|s| s.has_authorization);
        if resp.status() == StatusCode::NOT_MODIFIED {
            let merged_opt = merge_304_entry(
                old_entry,
                resp.headers(),
                req_headers,
                has_auth,
                self.max_object_bytes,
                rules,
                req_started_secs,
                now_secs,
            )
            .filter(|merged| {
                post_snap.as_ref().is_none_or(|post| {
                    build_secondary_key(upstream_id, &merged.vary_headers, &post.headers)
                        == merged.secondary_key
                })
            });
            if let Some(merged) = merged_opt {
                let merged_arc = Arc::new(merged);
                self.put_async_fenced(
                    primary_key.to_string(),
                    merged_arc.secondary_key.clone(),
                    merged_arc,
                    start_epoch,
                    start_ext_epoch,
                )
                .await;
            } else {
                self.evict_variant(primary_key, &old_entry.secondary_key);
            }
            return;
        }
        let initial_age_secs = compute_initial_age_secs(resp.headers(), req_started_secs, now_secs);
        let Some(policy) = evaluate_response_cacheability(
            resp.status(),
            resp.headers(),
            has_auth,
            self.max_object_bytes,
            rules,
        )
        .filter(|policy| {
            post_snap.as_ref().is_none_or(|post| {
                build_secondary_key(upstream_id, &policy.vary_headers, &post.headers)
                    == build_secondary_key(upstream_id, &policy.vary_headers, req_headers)
            })
        }) else {
            return;
        };
        let secondary_key = build_secondary_key(upstream_id, &policy.vary_headers, req_headers);
        let (parts, mut body) = resp.into_parts();
        // Enforce bounded streaming collection strictly capped at `max_object_bytes` so an
        // oversized SWR origin response can NEVER exhaust memory.
        let mut buf = Vec::new();
        loop {
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => return,
                frame_res = body.frame() => {
                    match frame_res {
                        Some(Ok(frame)) => {
                            if has_non_ok_grpc_trailer(&frame) {
                                return;
                            }
                            if let Some(data) = frame.data_ref() {
                                if buf.len().saturating_add(data.len()) > self.max_object_bytes {
                                    return;
                                }
                                buf.extend_from_slice(data);
                            }
                        }
                        Some(Err(_)) => return,
                        None => break,
                    }
                }
            }
        }
        let mut clean_headers = HeaderMap::with_capacity(parts.headers.len());
        copy_end_to_end_headers(&parts.headers, &mut clean_headers, false);
        let headers: Vec<(String, Vec<u8>)> = clean_headers
            .iter()
            .filter(|(n, _)| !n.as_str().eq_ignore_ascii_case("x-cache"))
            .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
            .collect();
        let entry = Arc::new(CachedEntry {
            primary_key: primary_key.to_string(),
            secondary_key: secondary_key.clone(),
            upstream_id: upstream_id.to_string(),
            status: parts.status.as_u16(),
            headers,
            body: buf,
            stored_at_secs: now_secs,
            initial_age_secs,
            max_age_secs: policy.max_age_secs,
            stale_while_revalidate_secs: policy.stale_while_revalidate_secs,
            stale_if_error_secs: policy.stale_if_error_secs,
            must_revalidate: policy.must_revalidate,
            vary_headers: policy.vary_headers,
            etag: policy.etag,
            last_modified: policy.last_modified,
            tags: policy.tags,
        });
        self.put_async_fenced(
            primary_key.to_string(),
            secondary_key,
            entry,
            start_epoch,
            start_ext_epoch,
        )
        .await;
    }

    async fn invalidate_uri(self: &Arc<Self>, key: String) {
        if self.purge_bus.is_some() {
            let cache = Arc::clone(self);
            let _ =
                tokio::task::spawn_blocking(move || cache.purge_entries(&PurgeMode::Exact, &key))
                    .await;
        } else {
            self.purge_entries(&PurgeMode::Exact, &key);
        }
    }

    async fn distributed_ready(self: &Arc<Self>) -> bool {
        if self.purge_bus.is_none() {
            return true;
        }
        let cache = Arc::clone(self);
        matches!(
            tokio::task::spawn_blocking(move || cache.poll_distributed_purges()).await,
            Ok(Ok(_))
        )
    }

    #[allow(clippy::too_many_lines)]
    async fn lookup_matching_variant_async(
        self: &Arc<Self>,
        upstream_id: &str,
        primary_key: &str,
        req_headers: &HeaderMap,
    ) -> Option<Arc<CachedEntry>> {
        let _ = self.sync_ext_epoch_and_unlink();
        let l2_ext_epoch_before = self
            .external_storage
            .as_ref()
            .map(|(_, c)| c.current_epoch());
        let (candidates, ext_secondary_keys): (Vec<_>, Vec<String>) = {
            let mut guard = self.state.lock().ok()?;
            if let Some(variants) = guard.buckets.get(primary_key) {
                for (sk, (_, entry)) in variants {
                    if entry.upstream_id == upstream_id && secondary_matches(entry, req_headers) {
                        let hit = Arc::clone(entry);
                        let h = guard.sketch.key_hash(primary_key, sk);
                        guard.sketch.increment(h);
                        return Some(hit);
                    }
                }
            }
            let ext_keys = if self.external_storage.is_some() {
                guard
                    .external_variants
                    .get(primary_key)
                    .map(|v| v.iter().map(|(sk, _)| sk.clone()).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let disk_cands = if self.disk_dir.is_some() {
                guard
                    .l2_index
                    .variants(primary_key)
                    .filter(|(key, names)| {
                        key.1 >= guard.first_readable_seq
                            && names.upstream() == upstream_id
                            && !guard.l2_index.failed_unlinks.contains(key)
                    })
                    .map(|(key, names)| (key, names.clone()))
                    .collect()
            } else {
                Vec::new()
            };
            (disk_cands, ext_keys)
        };
        if let Some((ext, coord)) = &self.external_storage {
            let l1_epoch_before = self.purge_epoch.load(Ordering::Acquire);
            let default_sk = build_secondary_key(upstream_id, &[], req_headers);
            let mut to_check = ext_secondary_keys;
            if !to_check.iter().any(|s| s == &default_sk) {
                to_check.insert(0, default_sk);
            }
            // Hold `coord.lock` across BOTH the external lookup and the L1 promotion (strict lock
            // order: `disk_commit -> coord.lock -> state`) so a concurrent `purge()` or
            // `evict_variant()` can never interleave between local clearing and external purge.
            let _ext_lock = coord.acquire_lock().ok();
            let read_ext_epoch = coord.current_epoch();
            let mut hit = None;
            for sk in to_check {
                if let Some(entry) = ext.get(primary_key, &sk)
                    && entry.primary_key == primary_key
                    && entry.upstream_id == upstream_id
                    && secondary_matches(&entry, req_headers)
                {
                    hit = Some(entry);
                    break;
                }
            }
            if let Some(entry) = hit {
                let _ = self.sync_ext_epoch_and_unlink_locked(read_ext_epoch);
                if let Ok(mut guard) = self.state.lock() {
                    if self.purge_epoch.load(Ordering::Acquire) != l1_epoch_before
                        || coord.current_epoch() != read_ext_epoch
                    {
                        return None;
                    }
                    let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                    self.put_l1_only(
                        &mut guard,
                        primary_key,
                        &entry.secondary_key,
                        Arc::clone(&entry),
                        seq,
                    );
                    guard.record_external_variant(
                        primary_key,
                        &entry.secondary_key,
                        &entry.tags,
                        self.max_vary_variants,
                    );
                }
                return Some(entry);
            }
        }
        for (key, names) in candidates {
            let cache = Arc::clone(self);
            let read = tokio::task::spawn_blocking(move || {
                read_l2_entry_from_disk(
                    cache.disk_dir.as_ref()?,
                    names.stem(),
                    cache.l2_cipher.as_deref(),
                )
            })
            .await
            .ok()
            .flatten();
            if let Some(entry) = read
                && entry.primary_key == primary_key
                && entry.upstream_id == upstream_id
                && secondary_matches(&entry, req_headers)
            {
                return self.promote(key, Arc::new(entry), l2_ext_epoch_before);
            }
        }
        None
    }

    fn promote(
        &self,
        key: DiskKey,
        entry: Arc<CachedEntry>,
        expected_ext_epoch: Option<u64>,
    ) -> Option<Arc<CachedEntry>> {
        let _ext_lock = self
            .external_storage
            .as_ref()
            .and_then(|(_, coord)| coord.acquire_lock().ok());
        if let Some((_, coord)) = &self.external_storage {
            let cur_ext = coord.current_epoch();
            let _ = self.sync_ext_epoch_and_unlink_locked(cur_ext);
            if expected_ext_epoch.is_some_and(|exp| exp != cur_ext) {
                return None;
            }
        }
        let mut state = self.state.lock().ok()?;
        if key.1 < state.first_readable_seq {
            return None;
        }
        let stem = state.l2_index.entries.get(&key)?.names.stem();
        if state.pending.contains_key(stem) || state.l2_index.failed_unlinks.contains(&key) {
            return None;
        }
        if let Some((_, newer)) = state
            .buckets
            .get(entry.primary_key.as_str())
            .and_then(|variants| variants.get(entry.secondary_key.as_str()))
        {
            return Some(Arc::clone(newer));
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        self.put_l1_only(
            &mut state,
            &entry.primary_key,
            &entry.secondary_key,
            Arc::clone(&entry),
            seq,
        );
        Some(entry)
    }

    fn store_l1_fenced(
        &self,
        primary_key: &str,
        secondary_key: &str,
        entry: &Arc<CachedEntry>,
        expected_epoch: u64,
        expected_ext_epoch: Option<u64>,
    ) -> Option<(Arc<str>, u64)> {
        let stem = self
            .disk_dir
            .as_ref()
            .filter(|_| self.disk_max_bytes != 0)
            .map(|_| Arc::<str>::from(self.l2_file_stem(&hash_l2_key(primary_key, secondary_key))));
        if let (Some((_, coord)), Some(exp_ext)) = (&self.external_storage, expected_ext_epoch) {
            let cur_ext = coord.current_epoch();
            if cur_ext != exp_ext {
                let _ = self.sync_ext_epoch_and_unlink_locked(cur_ext);
                return None;
            }
            if self.purge_epoch.load(Ordering::Acquire) != expected_epoch {
                return None;
            }
            // Sync any stale prior-epoch state without advancing `purge_epoch` past this valid
            // post-purge writer.
            let needs_sync = self.state.lock().is_ok_and(|g| g.last_ext_epoch != cur_ext);
            if needs_sync && let Ok(_commit) = self.disk_commit.lock() {
                let to_unlink = self
                    .state
                    .lock()
                    .ok()
                    .map(|mut g| self.sync_state_ext_epoch(&mut g, cur_ext).1)
                    .unwrap_or_default();
                if let Some(dir) = &self.disk_dir {
                    for (k, item) in to_unlink {
                        self.unlink_disk(dir, k, item);
                    }
                }
            }
        }
        let mut state = self.state.lock().ok()?;
        if self.purge_epoch.load(Ordering::Acquire) != expected_epoch {
            return None;
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        self.put_l1_only(
            &mut state,
            primary_key,
            secondary_key,
            Arc::clone(entry),
            seq,
        );
        let stem = stem?;
        if state.disk_retired {
            return None;
        }
        // A newer writer supersedes this ticket, even if its entry is later
        // evicted. Retain only active writers, never a per-key tombstone.
        state.pending.insert(Arc::clone(&stem), seq);
        Some((stem, seq))
    }

    fn store_l1(
        &self,
        primary_key: &str,
        secondary_key: &str,
        entry: &Arc<CachedEntry>,
        expected_epoch: u64,
    ) -> Option<(Arc<str>, u64)> {
        self.store_l1_fenced(primary_key, secondary_key, entry, expected_epoch, None)
    }

    async fn put_async_fenced(
        self: &Arc<Self>,
        primary_key: String,
        secondary_key: String,
        entry: Arc<CachedEntry>,
        expected_epoch: u64,
        expected_ext_epoch: u64,
    ) {
        let ticket = if let Some((ext, coord)) = &self.external_storage {
            let Ok(_ext_lock) = coord.acquire_lock() else {
                return;
            };
            let cur_ext = coord.current_epoch();
            if self.purge_epoch.load(Ordering::Acquire) != expected_epoch
                || cur_ext != expected_ext_epoch
            {
                let _ = self.sync_ext_epoch_and_unlink_locked(cur_ext);
                return;
            }
            ext.put(&primary_key, &secondary_key, Arc::clone(&entry));
            let ticket = self.store_l1_fenced(
                &primary_key,
                &secondary_key,
                &entry,
                expected_epoch,
                Some(expected_ext_epoch),
            );
            if let Ok(mut guard) = self.state.lock() {
                guard.record_external_variant(
                    &primary_key,
                    &secondary_key,
                    &entry.tags,
                    self.max_vary_variants,
                );
            }
            ticket
        } else {
            self.store_l1(&primary_key, &secondary_key, &entry, expected_epoch)
        };
        let Some(ticket) = ticket else {
            return;
        };
        let cache = Arc::clone(self);
        let expected_ext_opt = self
            .external_storage
            .is_some()
            .then_some(expected_ext_epoch);
        let _ = tokio::task::spawn_blocking(move || {
            cache.write_l2_entry(&entry, expected_epoch, expected_ext_opt, ticket);
        })
        .await;
    }

    // Called only after a replacement snapshot has passed every fallible
    // validation. Draining requests can still use their original L1.
    // Acquires `coord.lock` outermost (strict order: `coord.lock -> disk_commit -> state`) so L2
    // ownership transfer AND active-generation registration happen atomically with zero purge gap!
    pub(crate) fn retire_disk(&self, replacement: Option<&Arc<Self>>) {
        let _ext_lock = self
            .external_storage
            .as_ref()
            .and_then(|(_, coord)| coord.acquire_lock().ok());
        if let Some(dir) = &self.disk_dir {
            let (mut bytes, mut index, first) = {
                let Ok(_commit) = self.disk_commit.lock() else {
                    return;
                };
                let Ok(mut state) = self.state.lock() else {
                    return;
                };
                state.disk_retired = true;
                state.pending.clear();
                let bytes = std::mem::take(&mut state.l2_bytes);
                let index = std::mem::take(&mut state.l2_index);
                let first = self.seq.load(Ordering::Relaxed);
                (bytes, index, first)
            };

            // A changed configuration starts cold. Still transfer ownership of
            // old files for purge and accounting, or a later restart could bring
            // back content purged after this reload. No copy of the tree.
            if let Some(next) = replacement.filter(|n| n.disk_dir.as_ref() == Some(dir)) {
                let Ok(_next_commit) = next.disk_commit.lock() else {
                    return;
                };
                if bytes > next.disk_max_bytes {
                    index.entries.retain(|key, item| {
                        if bytes <= next.disk_max_bytes {
                            return true;
                        }
                        let path = dir.join(format!("{}.cache", item.names.stem()));
                        if let Err(e) = std::fs::remove_file(path)
                            && e.kind() != std::io::ErrorKind::NotFound
                        {
                            let tombstone = dir.join(format!("{}.purged", item.names.stem()));
                            if let Err(tomb_err) = std::fs::write(&tombstone, b"") {
                                tracing::error!(
                                    cache = %self.id,
                                    stem = %item.names.stem(),
                                    unlink_error = %e,
                                    tombstone_error = %tomb_err,
                                    "L2 eviction unlink and tombstone persistence both failed on reload"
                                );
                            } else {
                                tracing::warn!(
                                    cache = %self.id,
                                    error = %e,
                                    "L2 eviction on reload failed, persisted tombstone and kept retryable"
                                );
                            }
                            index.failed_unlinks.insert(*key);
                            return true;
                        }
                        let _ = std::fs::remove_file(
                            dir.join(format!("{}.purged", item.names.stem())),
                        );
                        index.failed_unlinks.remove(key);
                        bytes -= item.file_bytes;
                        false
                    });
                }
                if let Ok(mut state) = next.state.lock() {
                    state.l2_index = index;
                    state.l2_bytes = bytes;
                    state.first_readable_seq = first;
                    if let Some((_, coord)) = &next.external_storage {
                        state.last_ext_epoch = coord.current_epoch();
                    }
                    next.seq.store(first, Ordering::Relaxed);
                }
            }
        }
        if let Some(next) = replacement {
            next.register_as_active_external();
        }
    }

    fn evict_variant(&self, primary_key: &str, secondary_key: &str) {
        // Strict global lock order: `coord.lock -> disk_commit -> state`.
        let _ext_lock = self
            .external_storage
            .as_ref()
            .and_then(|(_, coord)| coord.acquire_lock().ok());
        let (ext_epochs, active_other) = if let Some((ext, coord)) = &self.external_storage {
            let prev_epoch = coord.epoch.fetch_add(1, Ordering::AcqRel);
            let next_epoch = prev_epoch.wrapping_add(1);
            let _ = ext.purge(&PurgeMode::Exact, primary_key);
            let active = coord
                .active_cache()
                .filter(|c| !std::ptr::eq(Arc::as_ptr(c), self));
            (Some((prev_epoch, next_epoch)), active)
        } else {
            (None, None)
        };
        {
            let Ok(_commit) = self.disk_commit.lock() else {
                return;
            };
            let stem = self
                .disk_dir
                .as_ref()
                .map(|_| self.l2_file_stem(&hash_l2_key(primary_key, secondary_key)));
            let (removed, synced_unlinks) = {
                let Ok(mut guard) = self.state.lock() else {
                    return;
                };
                self.purge_epoch.fetch_add(1, Ordering::AcqRel);
                let synced_unlinks = if let Some((prev_ep, next_ep)) = ext_epochs {
                    let (_, to_unlink) = self.sync_state_ext_epoch(&mut guard, prev_ep);
                    guard.last_ext_epoch = next_ep;
                    to_unlink
                } else {
                    Vec::new()
                };
                if guard.external_variants.remove(primary_key).is_some() {
                    guard.external_variant_order.retain(|pk| pk != primary_key);
                }
                guard.remove_variant(primary_key, secondary_key, true);
                if guard
                    .buckets
                    .get(primary_key)
                    .is_some_and(HashMap::is_empty)
                {
                    guard.buckets.remove(primary_key);
                }
                if guard.order.len() > guard.live_entries.saturating_mul(2).saturating_add(64) {
                    guard.compact_order(true);
                }
                let removed = stem
                    .and_then(|stem| guard.l2_index.find(primary_key, &stem))
                    .and_then(|key| guard.remove_disk(key));
                (removed, synced_unlinks)
            };
            if let Some(dir) = &self.disk_dir {
                for (k, item) in synced_unlinks {
                    self.unlink_disk(dir, k, item);
                }
                if let Some((key, item)) = removed {
                    self.unlink_disk(dir, key, item);
                }
            }
        }
        if let Some(active) = active_other {
            let _ = active.purge_local_locked(&PurgeMode::Exact, primary_key, ext_epochs);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn put_l1_only(
        &self,
        guard: &mut L1Inner,
        primary_key: &str,
        secondary_key: &str,
        entry: Arc<CachedEntry>,
        seq: u64,
    ) {
        let size = entry.approx_bytes() + primary_key.len() + secondary_key.len();
        if size > self.memory_max_bytes {
            // A newer version may only fit on disk. Never keep serving the old
            // L1 version just because this replacement cannot be admitted.
            if guard
                .remove_variant(primary_key, secondary_key, true)
                .is_some()
            {
                if guard
                    .buckets
                    .get(primary_key)
                    .is_some_and(HashMap::is_empty)
                {
                    guard.buckets.remove(primary_key);
                }
                guard.compact_order(false);
            }
            return;
        }
        let incoming_hash = guard.sketch.key_hash(primary_key, secondary_key);
        guard.sketch.increment(incoming_hash);
        let incoming_freq = guard.sketch.estimate(incoming_hash);
        let prior_key = guard.remove_variant(primary_key, secondary_key, true);
        let replacing_existing = prior_key.is_some();

        if let Some(variants) = guard.buckets.get(primary_key)
            && variants.len() >= self.max_vary_variants
            && let Some(victim_sk) = variants
                .iter()
                .min_by_key(|(_, (seq, _))| *seq)
                .map(|(sk, _)| Arc::clone(sk))
        {
            guard.remove_variant(primary_key, &victim_sk, true);
        }

        // W-TinyLFU frequency-biased eviction & admission filter:
        // Sample up to 8 oldest live candidates from the queue, pick the lowest-frequency victim,
        // and reject scan-polluting one-hit-wonders when the cache is warm and every candidate
        // victim is strictly hotter (`victim_freq >= 3 && incoming_freq < victim_freq`).
        while guard.current_bytes.saturating_add(size) > self.memory_max_bytes {
            let mut sampled: Vec<(Arc<str>, Arc<str>, u64, u8)> = Vec::with_capacity(8);
            while sampled.len() < 8 {
                let Some((pk, sk, popped_seq)) = guard.order.pop_front() else {
                    break;
                };
                let is_live = guard
                    .buckets
                    .get(&pk)
                    .and_then(|v| v.get(&sk))
                    .is_some_and(|(stored_seq, _)| *stored_seq == popped_seq);
                if is_live {
                    let freq = guard.sketch.estimate(guard.sketch.key_hash(&pk, &sk));
                    sampled.push((pk, sk, popped_seq, freq));
                } else {
                    guard.stale_bytes = guard
                        .stale_bytes
                        .saturating_sub(size_of::<OrderSlot>() + pk.len() + sk.len());
                }
            }
            if sampled.is_empty() {
                guard.current_bytes = 0;
                guard.live_entries = 0;
                guard.buckets.clear();
                break;
            }

            // Pick lowest `(freq, seq)` as the eviction victim.
            let Some((best_pos, _)) = sampled
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, _, seq, freq))| (*freq, *seq))
            else {
                break;
            };
            let victim_freq = sampled[best_pos].3;

            // TinyLFU admission filter: protect hot working set from one-hit-wonder scan pollution.
            if !replacing_existing
                && victim_freq >= 3
                && incoming_freq < victim_freq
                && guard.current_bytes >= self.memory_max_bytes.saturating_mul(7) / 8
            {
                for (pk, sk, seq, _) in sampled {
                    guard.order.push_back((pk, sk, seq));
                }
                return;
            }

            let (evict_primary, evict_secondary, _, _) = sampled.swap_remove(best_pos);
            // Re-enqueue surviving hotter candidates so they stay protected in the working set.
            for (pk, sk, seq, _) in sampled {
                guard.order.push_back((pk, sk, seq));
            }

            guard.remove_variant(&evict_primary, &evict_secondary, false);
            if guard
                .buckets
                .get(&evict_primary)
                .is_some_and(HashMap::is_empty)
            {
                guard.buckets.remove(&evict_primary);
            }
        }

        let pk = guard
            .buckets
            .get_key_value(primary_key)
            .map_or_else(|| Arc::<str>::from(primary_key), |(pk, _)| Arc::clone(pk));
        let sk = prior_key.unwrap_or_else(|| Arc::from(secondary_key));
        guard
            .buckets
            .entry(Arc::clone(&pk))
            .or_default()
            .insert(Arc::clone(&sk), (seq, entry));
        guard.order.push_back((pk, sk, seq));
        guard.live_entries += 1;
        guard.current_bytes += size;
        let restore = guard.order.len() > guard.live_entries.saturating_mul(2).saturating_add(64);
        if restore || guard.charged_bytes() > self.memory_max_bytes {
            guard.compact_order(restore);
        }
    }

    fn encode_l2(&self, entry: &CachedEntry, stem: &str) -> Option<Vec<u8>> {
        // Plain files keep the magic and the inner frame in a single buffer.
        let mut inner = Vec::with_capacity(entry.body.len().saturating_add(512));
        if self.l2_cipher.is_none() {
            inner.extend_from_slice(L2_MAGIC_PLAIN);
        }
        let offset = inner.len();
        inner.extend_from_slice(&[0; 4]);
        if serde_json::to_writer(&mut inner, &entry.to_meta()).is_err() {
            return None;
        }
        let Ok(meta_len) = u32::try_from(inner.len() - offset - 4) else {
            return None;
        };
        inner[offset..offset + 4].copy_from_slice(&meta_len.to_be_bytes());
        inner.extend_from_slice(&entry.body);
        let on_disk = if let Some(cipher) = &self.l2_cipher {
            let mut nonce_bytes = [0u8; 12];
            if fill_os_random(&mut nonce_bytes).is_err() {
                return None;
            }
            let nonce = Nonce::from(nonce_bytes);
            let aad = build_l2_aad(stem);
            let Ok(ciphertext) = cipher.encrypt(
                &nonce,
                Payload {
                    msg: inner.as_ref(),
                    aad: &aad,
                },
            ) else {
                return None;
            };
            let mut framed = Vec::with_capacity(4 + 12 + ciphertext.len());
            framed.extend_from_slice(L2_MAGIC_ENCRYPTED);
            framed.extend_from_slice(&nonce_bytes);
            framed.extend_from_slice(&ciphertext);
            framed
        } else {
            inner
        };

        let file_bytes = on_disk.len() as u64;
        if file_bytes > self.disk_max_bytes {
            return None;
        }

        Some(on_disk)
    }

    // Caller holds disk_commit, but never the state lock during file I/O.
    // An unsuccessful removal must stay hidden, charged, retryable, AND persist a `<stem>.purged`
    // tombstone marker so even a cold restart never resurrects an invalidated entry.
    fn unlink_disk(&self, dir: &Path, key: DiskKey, item: DiskRecord) -> bool {
        let stem = item.names.stem();
        let cache_path = dir.join(format!("{stem}.cache"));
        let tombstone_path = dir.join(format!("{stem}.purged"));
        if let Err(err) = std::fs::remove_file(&cache_path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            if let Err(tomb_err) = std::fs::write(&tombstone_path, b"") {
                tracing::error!(
                    cache = %self.id,
                    stem = %stem,
                    unlink_error = %err,
                    tombstone_error = %tomb_err,
                    "L2 unlink and tombstone persistence both failed"
                );
            } else {
                tracing::warn!(
                    cache = %self.id,
                    error = %err,
                    "L2 unlink failed, persisted tombstone and kept retryable"
                );
            }
            if let Ok(mut guard) = self.state.lock() {
                guard.l2_bytes += item.file_bytes;
                guard.l2_index.failed_unlinks.insert(key);
                guard.l2_index.entries.insert(key, item);
            }
            return false;
        }
        let _ = std::fs::remove_file(&tombstone_path);
        true
    }

    // Reserve space before rename. Do not evict readable objects to make
    // room for a write that cannot fit alongside failed deletions.
    fn make_disk_room(&self, dir: &Path, replacing: Option<DiskKey>, size: u64) -> bool {
        let limit = self.disk_max_bytes.saturating_sub(size);
        loop {
            let Ok(mut guard) = self.state.lock() else {
                return false;
            };
            let index = &guard.l2_index;
            let old_bytes = replacing
                .and_then(|key| index.entries.get(&key))
                .map_or(0, |item| item.file_bytes);
            if guard.l2_bytes - old_bytes <= limit {
                return true;
            }
            let blocked: u64 = index
                .failed_unlinks
                .iter()
                .filter(|key| Some(**key) != replacing)
                .filter_map(|key| index.entries.get(key))
                .map(|item| item.file_bytes)
                .sum();
            if blocked > limit {
                return false;
            }
            let oldest = index
                .entries
                .keys()
                .filter(|key| Some(**key) != replacing && !index.failed_unlinks.contains(*key))
                .min_by_key(|(_, seq)| *seq)
                .copied();
            let Some((key, victim)) = oldest.and_then(|key| guard.remove_disk(key)) else {
                return false;
            };
            drop(guard);
            if !self.unlink_disk(dir, key, victim) {
                return false;
            }
        }
    }

    fn write_l2_entry(
        &self,
        entry: &CachedEntry,
        expected_epoch: u64,
        expected_ext_epoch: Option<u64>,
        (stem, seq): (Arc<str>, u64),
    ) {
        static TEMP_ID: AtomicU64 = AtomicU64::new(0);
        let Some(dir) = &self.disk_dir else { return };
        let temp_id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".tmp-{stem}-{}-{temp_id}", std::process::id()));
        let final_path = dir.join(format!("{stem}.cache"));
        let ext_epoch_ok = || match (&self.external_storage, expected_ext_epoch) {
            (Some((_, coord)), Some(exp)) => coord.current_epoch() == exp,
            _ => true,
        };
        let file_bytes = (self.purge_epoch.load(Ordering::Acquire) == expected_epoch
            && ext_epoch_ok())
        .then(|| self.encode_l2(entry, &stem))
        .flatten()
        .and_then(|buf| {
            std::fs::write(&tmp_path, &buf)
                .ok()
                .map(|()| buf.len() as u64)
        });
        // Strict global lock order: `coord.lock -> disk_commit -> state`.
        let _ext_lock = self
            .external_storage
            .as_ref()
            .and_then(|(_, coord)| coord.acquire_lock().ok());
        let Ok(_commit) = self.disk_commit.lock() else {
            let _ = std::fs::remove_file(&tmp_path);
            return;
        };
        let old_key = {
            let Ok(guard) = self.state.lock() else {
                let _ = std::fs::remove_file(&tmp_path);
                return;
            };
            if guard.pending.get(&stem) != Some(&seq) {
                drop(guard);
                let _ = std::fs::remove_file(&tmp_path);
                return;
            }
            guard
                .l2_index
                .find_or_failed_stem(&entry.primary_key, &stem)
        };
        let published = file_bytes.filter(|size| {
            let renamed = self.purge_epoch.load(Ordering::Acquire) == expected_epoch
                && ext_epoch_ok()
                && self.make_disk_room(dir, old_key, *size)
                && std::fs::rename(&tmp_path, &final_path).is_ok();
            if renamed {
                // Only remove any prior tombstone AFTER the replacement file is atomically in place.
                let _ = std::fs::remove_file(dir.join(format!("{stem}.purged")));
            }
            renamed
        });
        let (stale_unlinks, old_to_unlink) = {
            let Ok(mut guard) = self.state.lock() else {
                let _ = std::fs::remove_file(&tmp_path);
                return;
            };
            let stale_unlinks = if let Some((_, coord)) = &self.external_storage {
                let cur_ext = coord.current_epoch();
                if expected_ext_epoch.is_some_and(|exp| exp != cur_ext) {
                    let (changed, to_unlink) = self.sync_state_ext_epoch(&mut guard, cur_ext);
                    if changed {
                        self.purge_epoch.fetch_add(1, Ordering::AcqRel);
                    }
                    to_unlink
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            if guard.pending.get(&stem) == Some(&seq) {
                guard.pending.remove(&stem);
            }
            let old = old_key.and_then(|key| guard.remove_disk(key));
            if let Some(file_bytes) = published {
                guard.l2_index.insert(
                    stem,
                    L2IndexEntry {
                        primary_key: entry.primary_key.clone(),
                        upstream_id: entry.upstream_id.clone(),
                        tags: entry.tags.clone(),
                        file_bytes,
                        inserted_seq: seq,
                    },
                );
                guard.l2_bytes += file_bytes;
                (stale_unlinks, None)
            } else {
                (stale_unlinks, old)
            }
        };
        for (k, item) in stale_unlinks {
            self.unlink_disk(dir, k, item);
        }
        if published.is_none() {
            let _ = std::fs::remove_file(&tmp_path);
            if let Some((key, item)) = old_to_unlink {
                self.unlink_disk(dir, key, item);
            }
        }
    }

    /// Executes local L1/L2 purge and disk file unlinking (caller holds `coord.lock` when
    /// `ext_epochs.is_some()`). Syncs any prior cross-generation purge before updating
    /// `last_ext_epoch`. Returns `(succeeded_purges, failed_disk_unlinks)`.
    #[allow(clippy::too_many_lines)]
    fn purge_local_locked(
        &self,
        mode: &PurgeMode,
        target: &str,
        ext_epochs: Option<(u64, u64)>,
    ) -> (usize, usize) {
        let Ok(_commit) = self.disk_commit.lock() else {
            return (0, 0);
        };
        let mut to_unlink = Vec::new();
        let mut local_purged = 0usize;
        {
            let Ok(mut guard) = self.state.lock() else {
                return (0, 0);
            };
            self.purge_epoch.fetch_add(1, Ordering::AcqRel);
            if let Some((prev_ep, next_ep)) = ext_epochs {
                // Sync any prior cross-generation purge BEFORE advancing `last_ext_epoch` so
                // entries invalidated by another generation cannot remain orphaned in this L1/L2.
                let (_, synced_unlinks) = self.sync_state_ext_epoch(&mut guard, prev_ep);
                to_unlink.extend(synced_unlinks);
                guard.last_ext_epoch = next_ep;
            }
            let mut freed = 0;
            let mut purged_stems = HashSet::new();
            let has_disk = !guard.l2_index.entries.is_empty();
            let matches = |pk: &str, tags: &[String]| match mode {
                PurgeMode::Exact => primary_key_matches_exact(pk, target),
                PurgeMode::Prefix => primary_key_matches_prefix(pk, target),
                PurgeMode::Tag => tags.iter().any(|t| t == target),
            };
            guard.buckets.retain(|pk, variants| {
                variants.retain(|sk, (_, entry)| {
                    if !matches(pk, &entry.tags) {
                        return true;
                    }
                    freed += entry.approx_bytes() + pk.len() + sk.len();
                    local_purged += 1;
                    if has_disk {
                        purged_stems.insert(self.l2_file_stem(&hash_l2_key(pk, sk)));
                    }
                    false
                });
                !variants.is_empty()
            });
            if local_purged != 0 {
                guard.current_bytes -= freed;
                guard.live_entries -= local_purged;
                guard.compact_order(false);
                if guard.buckets.capacity()
                    > guard.buckets.len().saturating_mul(4).saturating_add(64)
                {
                    guard.buckets.shrink_to_fit();
                }
            }
            let mut disk_freed = 0;
            let index = &mut guard.l2_index;
            index.entries.retain(|key, item| {
                if !matches(item.names.primary(), &item.tags) {
                    return true;
                }
                disk_freed += item.file_bytes;
                if !purged_stems.contains(item.names.stem()) {
                    local_purged += 1;
                }
                index.failed_unlinks.remove(key);
                to_unlink.push((
                    *key,
                    DiskRecord {
                        names: item.names.clone(),
                        tags: std::mem::take(&mut item.tags),
                        file_bytes: item.file_bytes,
                    },
                ));
                false
            });
            guard.l2_bytes -= disk_freed;
            if self.external_storage.is_some() {
                match mode {
                    PurgeMode::Exact => {
                        guard
                            .external_variants
                            .retain(|pk, _| !primary_key_matches_exact(pk, target));
                    }
                    PurgeMode::Prefix => {
                        guard
                            .external_variants
                            .retain(|pk, _| !primary_key_matches_prefix(pk, target));
                    }
                    PurgeMode::Tag => {
                        guard.external_variants.retain(|_, variants| {
                            variants.retain(|(_, tags)| !tags.iter().any(|t| t == target));
                            !variants.is_empty()
                        });
                    }
                }
                let state = &mut *guard;
                state
                    .external_variant_order
                    .retain(|pk| state.external_variants.contains_key(pk));
            }
        }
        let mut unlink_failures = 0usize;
        if let Some(dir) = &self.disk_dir {
            for (key, item) in to_unlink {
                if !self.unlink_disk(dir, key, item) {
                    unlink_failures += 1;
                }
            }
        }
        (local_purged, unlink_failures)
    }

    fn poll_distributed_purges(&self) -> Result<usize, Error> {
        self.purge_bus.as_ref().map_or(Ok(0), |bus| {
            bus.poll(|mode, target| self.purge_internal(mode, target))
        })
    }

    pub(crate) fn try_purge(&self, mode: &PurgeMode, target: &str) -> Result<usize, Error> {
        if let Some(bus) = &self.purge_bus {
            if let Err(error) = bus.publish(mode, target) {
                self.purge_internal(mode, target);
                return Err(error);
            }
            return self.poll_distributed_purges();
        }
        Ok(self.purge_internal(mode, target))
    }

    fn purge_internal(&self, mode: &PurgeMode, target: &str) -> usize {
        // Strict global lock order: `coord.lock -> disk_commit -> state`.
        let _ext_lock = self
            .external_storage
            .as_ref()
            .and_then(|(_, coord)| coord.acquire_lock().ok());
        let mut ext_purged = 0usize;
        let (ext_epochs, active_other) = if let Some((ext, coord)) = &self.external_storage {
            let prev_epoch = coord.epoch.fetch_add(1, Ordering::AcqRel);
            let next_epoch = prev_epoch.wrapping_add(1);
            ext_purged = ext.purge(mode, target);
            let active = coord
                .active_cache()
                .filter(|c| !std::ptr::eq(Arc::as_ptr(c), self));
            (Some((prev_epoch, next_epoch)), active)
        } else {
            (None, None)
        };
        let (self_purged, mut failed_unlinks) = self.purge_local_locked(mode, target, ext_epochs);
        let mut local_purged = self_purged;
        if let Some(active) = active_other {
            let (act_purged, act_failed) = active.purge_local_locked(mode, target, ext_epochs);
            local_purged = local_purged.max(act_purged);
            failed_unlinks += act_failed;
        }
        // Never allow an external backend purge count to hide failed local L2 disk unlinks.
        ext_purged.max(local_purged).saturating_sub(failed_unlinks)
    }

    /// Removes all matching L1 and L2 entries and returns the exact count of distinct entries purged.
    pub fn purge_entries(&self, mode: &PurgeMode, target: &str) -> usize {
        self.purge(mode, target)
    }

    /// Returns `(l1_bytes, l2_bytes)` current utilization.
    pub fn usage_bytes(&self) -> (usize, u64) {
        if let Ok(guard) = self.state.lock() {
            (guard.charged_bytes(), guard.l2_bytes)
        } else {
            (0, 0)
        }
    }
}

impl CacheStorage for HierarchicalCache {
    fn get(&self, primary_key: &str, secondary_key: &str) -> Option<Arc<CachedEntry>> {
        self.poll_distributed_purges().ok()?;
        let _ = self.sync_ext_epoch_and_unlink();
        let ext_epoch_before = self
            .external_storage
            .as_ref()
            .map(|(_, c)| c.current_epoch());
        if let Ok(mut guard) = self.state.lock() {
            let hit = guard
                .buckets
                .get(primary_key)
                .and_then(|v| v.get(secondary_key))
                .map(|(_, entry)| Arc::clone(entry));
            if let Some(entry) = hit {
                let h = guard.sketch.key_hash(primary_key, secondary_key);
                guard.sketch.increment(h);
                return Some(entry);
            }
        }
        let dir = self.disk_dir.as_ref()?;
        let stem = self.l2_file_stem(&hash_l2_key(primary_key, secondary_key));
        let key = {
            let state = self.state.lock().ok()?;
            state.l2_index.find(primary_key, &stem).filter(|key| {
                key.1 >= state.first_readable_seq && !state.l2_index.failed_unlinks.contains(key)
            })?
        };
        let entry = read_l2_entry_from_disk(dir, &stem, self.l2_cipher.as_deref())?;
        if entry.primary_key != primary_key || entry.secondary_key != secondary_key {
            return None;
        }
        self.promote(key, Arc::new(entry), ext_epoch_before)
    }

    fn put(&self, primary_key: &str, secondary_key: &str, entry: Arc<CachedEntry>) {
        if self.poll_distributed_purges().is_err() {
            return;
        }
        let epoch = self.purge_epoch.load(Ordering::Acquire);
        if let Some(ticket) = self.store_l1(primary_key, secondary_key, &entry, epoch) {
            self.write_l2_entry(&entry, epoch, None, ticket);
        }
    }

    fn purge(&self, mode: &PurgeMode, target: &str) -> usize {
        self.try_purge(mode, target).unwrap_or_else(|err| {
            tracing::error!(cache = %self.id, error = %err, "failed to publish distributed purge");
            0
        })
    }
}

fn load_persistent_l2_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, Error> {
    let raw = Zeroizing::new(std::fs::read(path).map_err(|source| Error::Io {
        context: format!("reading persistent L2 cache key file '{}'", path.display()),
        source,
    })?);
    if raw.len() == 32 {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        return Ok(out);
    }
    let text = core::str::from_utf8(&raw).map_err(|_| {
        Error::ConfigValidation(format!(
            "L2 cache key file '{}' must contain either 32 raw bytes or 64 hex characters",
            path.display()
        ))
    })?;
    let trimmed = text.trim();
    if trimmed.len() != 64 {
        return Err(Error::ConfigValidation(format!(
            "L2 cache key file '{}' must contain 32 raw bytes or 64 hex characters (got {} bytes)",
            path.display(),
            raw.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let bytes = trimmed.as_bytes();
    for i in 0..32 {
        let hi = decode_hex_nibble(bytes[i * 2]).ok_or_else(|| {
            Error::ConfigValidation(format!(
                "L2 cache key file '{}' contains invalid hex",
                path.display()
            ))
        })?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| {
            Error::ConfigValidation(format!(
                "L2 cache key file '{}' contains invalid hex",
                path.display()
            ))
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn derive_l2_key_tag(key: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"GateAegis-L2-KeyTag-v1:");
    h.update(key);
    let digest = h.finalize();
    let mut tag = String::with_capacity(16);
    for b in &digest[..8] {
        use core::fmt::Write as _;
        let _ = write!(tag, "{b:02x}");
    }
    tag
}

fn build_l2_aad(file_stem: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + file_stem.len());
    aad.extend_from_slice(b"GateAegis-L2-AEAD-v2:");
    aad.extend_from_slice(file_stem.as_bytes());
    aad
}

fn read_l2_entry_from_disk(
    dir: &Path,
    stem: &str,
    cipher: Option<&ChaCha20Poly1305>,
) -> Option<CachedEntry> {
    let data = std::fs::read(dir.join(format!("{stem}.cache"))).ok()?;
    let inner = decode_l2_envelope(&data, stem, cipher)?;
    if inner.len() < 4 {
        return None;
    }
    let meta_len = usize::try_from(u32::from_be_bytes(inner[..4].try_into().ok()?)).ok()?;
    if inner.len() < 4 + meta_len {
        return None;
    }
    let meta: CachedEntryMeta = serde_json::from_slice(&inner[4..4 + meta_len]).ok()?;
    let body = inner[4 + meta_len..].to_vec();
    Some(CachedEntry::from_meta_and_body(meta, body))
}

fn read_l2_meta_from_path(
    path: &Path,
    stem: &str,
    cipher: Option<&ChaCha20Poly1305>,
) -> Option<(CachedEntryMeta, u64)> {
    let data = std::fs::read(path).ok()?;
    let file_bytes = data.len() as u64;
    let inner = decode_l2_envelope(&data, stem, cipher)?;
    if inner.len() < 4 {
        return None;
    }
    let meta_len = usize::try_from(u32::from_be_bytes(inner[..4].try_into().ok()?)).ok()?;
    if inner.len() < 4 + meta_len {
        return None;
    }
    let meta: CachedEntryMeta = serde_json::from_slice(&inner[4..4 + meta_len]).ok()?;
    Some((meta, file_bytes))
}

fn decode_l2_envelope<'a>(
    data: &'a [u8],
    stem: &str,
    cipher: Option<&ChaCha20Poly1305>,
) -> Option<std::borrow::Cow<'a, [u8]>> {
    if data.len() < 4 {
        return None;
    }
    let magic = &data[..4];
    // Strictly enforce envelope mode agreement with configured encryption mode on every read (H3):
    // when `cipher` is configured, plaintext envelopes MUST be rejected; when unencrypted,
    // encrypted envelopes MUST be rejected.
    if let Some(cipher) = cipher {
        if magic != L2_MAGIC_ENCRYPTED || data.len() < 16 {
            return None;
        }
        let nonce_arr: [u8; 12] = data[4..16].try_into().ok()?;
        let nonce = Nonce::from(nonce_arr);
        let aad = build_l2_aad(stem);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &data[16..],
                    aad: &aad,
                },
            )
            .ok()
            .map(std::borrow::Cow::Owned)
    } else {
        if magic != L2_MAGIC_PLAIN {
            return None;
        }
        Some(std::borrow::Cow::Borrowed(&data[4..]))
    }
}

struct OwnedCoalesceGuard {
    cache: Arc<HierarchicalCache>,
    key: String,
    tx: Option<watch::Sender<CoalesceOutcome>>,
}

impl OwnedCoalesceGuard {
    fn finish(&mut self, outcome: CoalesceOutcome) {
        // Only remove `self.key` once (when `self.tx` is still owned) so Drop can NEVER evict
        // a successor in-flight entry registered after an explicit `finish()`.
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(outcome);
            if let Ok(mut map) = self.cache.inflight.lock() {
                map.remove(&self.key);
            }
        }
    }
}

impl Drop for OwnedCoalesceGuard {
    fn drop(&mut self) {
        self.finish(CoalesceOutcome::Bypass);
    }
}

struct SwrInflightGuard {
    cache: Arc<HierarchicalCache>,
    key: String,
}

impl Drop for SwrInflightGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.cache.swr_inflight.lock() {
            set.remove(&self.key);
        }
    }
}

enum CoalesceRole {
    Leader(watch::Sender<CoalesceOutcome>),
    Follower(watch::Receiver<CoalesceOutcome>),
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&s| s).await;
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct CacheControlDirectives {
    no_store: bool,
    no_cache: bool,
    private: bool,
    public: bool,
    must_revalidate: bool,
    max_age: Option<u64>,
    s_maxage: Option<u64>,
    stale_while_revalidate: u64,
    stale_if_error: u64,
}

/// Splits RFC 9111 `Cache-Control` directives on commas outside quoted strings so parameterized
/// directives like `private="Set-Cookie, X-User"` are never bypassed (C-2).
pub(crate) fn split_cc_outside_quotes(input: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    let mut escaped = false;
    input.split(move |ch| {
        if escaped {
            escaped = false;
        } else {
            match ch {
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                ',' if !quoted => return true,
                _ => {}
            }
        }
        false
    })
}

fn parse_cache_control(headers: &HeaderMap) -> CacheControlDirectives {
    let mut cc = CacheControlDirectives::default();
    for value in headers.get_all(CACHE_CONTROL) {
        let Ok(raw) = value.to_str() else { continue };
        for part in split_cc_outside_quotes(raw) {
            let (name, arg) = part
                .split_once('=')
                .map_or((part, None), |(key, val)| (key, Some(val)));
            let key = name.trim();
            if key.eq_ignore_ascii_case("private") {
                cc.private = true;
            } else if key.eq_ignore_ascii_case("no-cache") {
                cc.no_cache = true;
            } else if let Some(arg) = arg {
                let Ok(number) = arg.trim().trim_matches('"').parse::<u64>() else {
                    continue;
                };
                if key.eq_ignore_ascii_case("max-age") {
                    cc.max_age = Some(number);
                } else if key.eq_ignore_ascii_case("s-maxage") {
                    cc.s_maxage = Some(number);
                } else if key.eq_ignore_ascii_case("stale-while-revalidate") {
                    cc.stale_while_revalidate = number;
                } else if key.eq_ignore_ascii_case("stale-if-error") {
                    cc.stale_if_error = number;
                }
            } else if key.eq_ignore_ascii_case("no-store") {
                cc.no_store = true;
            } else if key.eq_ignore_ascii_case("public") {
                cc.public = true;
            } else if key.eq_ignore_ascii_case("must-revalidate")
                || key.eq_ignore_ascii_case("proxy-revalidate")
            {
                cc.must_revalidate = true;
            }
        }
    }
    cc
}

struct ResponseCachePolicy {
    max_age_secs: u64,
    stale_while_revalidate_secs: u64,
    stale_if_error_secs: u64,
    must_revalidate: bool,
    vary_headers: Vec<String>,
    etag: Option<String>,
    last_modified: Option<String>,
    tags: Vec<String>,
}

fn has_non_ok_grpc_trailer(frame: &http_body::Frame<Bytes>) -> bool {
    frame.trailers_ref().is_some_and(|trailers| {
        trailers
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.trim() != "0")
    })
}

fn evaluate_response_cacheability(
    status: StatusCode,
    headers: &HeaderMap,
    req_has_authorization: bool,
    max_object_bytes: usize,
    rules: &RouteCacheRules,
) -> Option<ResponseCachePolicy> {
    // Unconditionally exclude informational (1xx), partial (`206`), and standalone revalidation
    // (`304`) responses BEFORE consulting fallback TTL overrides (`valid_statuses`; H4 / P0 #5).
    if status.is_informational()
        || status == StatusCode::PARTIAL_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return None;
    }
    let fallback_ttl = rules.fallback_ttl_for_status(status);
    if fallback_ttl.is_none()
        && !matches!(
            status.as_u16(),
            200 | 203 | 204 | 300 | 301 | 404 | 410 | 414 | 501
        )
    {
        return None;
    }
    // Never cache responses carrying `Set-Cookie` (RFC 9111 safety), gRPC responses (which carry
    // RPC error status in HTTP/2 trailers), or non-OK `grpc-status` headers.
    if headers.contains_key(SET_COOKIE) {
        return None;
    }
    if headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/grpc")
                || media
                    .get(..17)
                    .is_some_and(|p| p.eq_ignore_ascii_case("application/grpc+"))
        })
    {
        return None;
    }
    if headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim() != "0")
    {
        return None;
    }
    if let Some(cl) = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && cl > max_object_bytes
    {
        return None;
    }

    let cc = parse_cache_control(headers);
    if cc.no_store || cc.private {
        return None;
    }
    if req_has_authorization && !(cc.public || cc.s_maxage.is_some() || cc.must_revalidate) {
        return None;
    }

    let mut vary_headers = Vec::new();
    for val in headers.get_all(VARY) {
        let Ok(s) = val.to_str() else {
            return None;
        };
        for tok in s.split(',') {
            let trimmed = tok.trim().to_ascii_lowercase();
            if trimmed == "*" {
                // `Vary: *` is unconditionally non-cacheable per RFC 9111 §4.1.
                return None;
            }
            if !trimmed.is_empty() && !vary_headers.contains(&trimmed) {
                vary_headers.push(trimmed);
            }
        }
    }
    vary_headers.sort_unstable();

    let max_age_secs = if cc.no_cache {
        0
    } else {
        cc.s_maxage.or(cc.max_age).or(fallback_ttl)?
    };

    let etag = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let last_modified = headers
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if max_age_secs == 0 && etag.is_none() && last_modified.is_none() {
        return None;
    }

    let tags = extract_cache_tags(headers);

    Some(ResponseCachePolicy {
        max_age_secs,
        stale_while_revalidate_secs: cc.stale_while_revalidate,
        stale_if_error_secs: cc.stale_if_error,
        // RFC 9111 §5.2.2.10: `s-maxage` implies `proxy-revalidate` on shared caches.
        must_revalidate: cc.must_revalidate || cc.no_cache || cc.s_maxage.is_some(),
        vary_headers,
        etag,
        last_modified,
        tags,
    })
}

fn extract_cache_tags(headers: &HeaderMap) -> Vec<String> {
    let mut tags = Vec::new();
    for hdr_name in ["cache-tag", "surrogate-key"] {
        for val in headers.get_all(hdr_name) {
            if let Ok(s) = val.to_str() {
                for tok in s.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                    let t = tok.trim();
                    if !t.is_empty() && !tags.iter().any(|x| x == t) {
                        tags.push(t.to_string());
                    }
                }
            }
        }
    }
    tags
}

/// Normalizes client `Accept-Encoding` into a finite set (`zstd`, `br`, `gzip`, `identity`) so
/// arbitrary header permutations cannot cause cache-variant cardinality explosions.
pub fn normalize_accept_encoding(headers: &HeaderMap) -> &'static str {
    let mut supports_zstd = false;
    let mut supports_br = false;
    let mut supports_gzip = false;

    for val in headers.get_all(ACCEPT_ENCODING) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for item in s.split(',') {
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim();
            let rejected = parts.any(|p| {
                let p = p.trim();
                p.strip_prefix("q=")
                    .and_then(|q| q.trim().parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            });
            if rejected {
                continue;
            }
            supports_zstd |= coding.eq_ignore_ascii_case("zstd");
            supports_br |= coding.eq_ignore_ascii_case("br");
            supports_gzip |= coding.eq_ignore_ascii_case("gzip");
        }
    }

    if supports_zstd {
        "zstd"
    } else if supports_br {
        "br"
    } else if supports_gzip {
        "gzip"
    } else {
        "identity"
    }
}

fn rewrite_normalized_accept_encoding(headers: &mut HeaderMap, normalized_ae: &'static str) {
    let had_header = headers.contains_key(ACCEPT_ENCODING);
    headers.remove(ACCEPT_ENCODING);
    if normalized_ae != "identity" {
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static(normalized_ae));
    } else if had_header {
        // Preserve explicit `identity` preference per RFC 9110 §12.5.3 when client explicitly
        // sent `Accept-Encoding` (e.g. `identity` or `gzip;q=0`).
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
}

/// Computes RFC 9111 §4.2.3 `corrected_initial_age` from incoming `Age`, `Date`, and
/// request-to-response delay so shared caches never extend origin lifetimes.
fn compute_initial_age_secs(
    resp_headers: &HeaderMap,
    req_started_secs: u64,
    resp_received_secs: u64,
) -> u64 {
    let age_value = resp_headers
        .get(AGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let apparent_age = resp_headers
        .get(DATE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_imf_fixdate_unix)
        .map_or(0, |date_secs| resp_received_secs.saturating_sub(date_secs));
    let response_delay = resp_received_secs.saturating_sub(req_started_secs);
    let corrected_age_value = age_value.saturating_add(response_delay);
    apparent_age.max(corrected_age_value)
}

/// Minimal RFC 9110 §5.6.7 IMF-fixdate parser (`"Sun, 06 Nov 1994 08:49:37 GMT"` -> Unix secs).
fn parse_imf_fixdate_unix(raw: &str) -> Option<u64> {
    let mut parts = raw.split_whitespace();
    let _weekday = parts.next()?;
    let day: i64 = parts.next()?.parse().ok()?;
    let month: i64 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = parts.next()?;
    if year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = year.parse().ok()?;
    let mut hms = parts.next()?.split(':');
    if parts.next() != Some("GMT") || parts.next().is_some() {
        return None;
    }
    let hour: i64 = hms.next()?.parse().ok()?;
    let min: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next()?.parse().ok()?;
    if hms.next().is_some()
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    // Howard Hinnant civil-from-days inverse (UTC days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    u64::try_from(total).ok()
}

fn primary_key_matches_exact(pk: &str, target: &str) -> bool {
    if pk == target {
        return true;
    }
    if !target.contains("://")
        && let Some((_, rest)) = pk.split_once("://")
    {
        return rest == target;
    }
    false
}

fn primary_key_matches_prefix(pk: &str, target: &str) -> bool {
    if pk.starts_with(target) {
        return true;
    }
    if !target.contains("://")
        && let Some((_, rest)) = pk.split_once("://")
    {
        return rest.starts_with(target);
    }
    false
}

fn build_primary_key(scheme: &str, authority: &str, path: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{scheme}://{authority}{path}?{q}"),
        _ => format!("{scheme}://{authority}{path}"),
    }
}

/// Computes a collision-free SHA-256 hex secondary key from `upstream_id` and length-prefixed
/// raw `Vary` request header values (H-1, H-4).
fn secondary_key_hex(
    upstream_id: &str,
    vary_headers: &[String],
    req_headers: &HeaderMap,
) -> [u8; 64] {
    let mut hasher = Sha256::new();
    hasher.update((upstream_id.len() as u64).to_be_bytes());
    hasher.update(upstream_id.as_bytes());
    hasher.update((vary_headers.len() as u64).to_be_bytes());

    for name in vary_headers {
        hasher.update((name.len() as u64).to_be_bytes());
        hasher.update(name.as_bytes());
        if name == "accept-encoding" {
            let ae = normalize_accept_encoding(req_headers);
            hasher.update(1u64.to_be_bytes());
            hasher.update((ae.len() as u64).to_be_bytes());
            hasher.update(ae.as_bytes());
        } else {
            let values = req_headers.get_all(name.as_str());
            hasher.update((values.iter().count() as u64).to_be_bytes());
            for value in &values {
                let v = value.as_bytes();
                hasher.update((v.len() as u64).to_be_bytes());
                hasher.update(v);
            }
        }
    }

    let digest = hasher.finalize();
    let mut output = [0; 64];
    let hex = b"0123456789abcdef";
    for (pair, byte) in output.as_chunks_mut::<2>().0.iter_mut().zip(digest) {
        pair[0] = hex[(byte >> 4) as usize];
        pair[1] = hex[(byte & 15) as usize];
    }
    output
}

fn build_secondary_key(
    upstream_id: &str,
    vary_headers: &[String],
    req_headers: &HeaderMap,
) -> String {
    secondary_key_hex(upstream_id, vary_headers, req_headers)
        .into_iter()
        .map(char::from)
        .collect()
}

fn secondary_matches(entry: &CachedEntry, req_headers: &HeaderMap) -> bool {
    entry.secondary_key.as_bytes()
        == secondary_key_hex(&entry.upstream_id, &entry.vary_headers, req_headers)
}

fn hash_l2_key(primary_key: &str, secondary_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update((primary_key.len() as u64).to_be_bytes());
    hasher.update(primary_key.as_bytes());
    hasher.update((secondary_key.len() as u64).to_be_bytes());
    hasher.update(secondary_key.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn build_revalidation_request(
    uri: &http::Uri,
    orig_headers: &HeaderMap,
    proxy_overrides: Option<&ProxyHeaderOverrides>,
    entry: &CachedEntry,
    normalized_ae: &'static str,
) -> Request<RequestBody> {
    let mut req = Request::new(RequestBody::empty(0));
    *req.method_mut() = Method::GET;
    *req.uri_mut() = uri.clone();
    *req.headers_mut() = orig_headers.clone();
    if let Some(overrides) = proxy_overrides {
        req.extensions_mut().insert(overrides.clone());
    }

    // Strip client conditional, range, and framing headers because revalidation sends an empty body (H6).
    for hdr in [
        IF_NONE_MATCH,
        IF_MODIFIED_SINCE,
        IF_MATCH,
        IF_UNMODIFIED_SINCE,
        RANGE,
        IF_RANGE,
        CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
    ] {
        req.headers_mut().remove(&hdr);
    }
    rewrite_normalized_accept_encoding(req.headers_mut(), normalized_ae);

    if let Some(etag) = &entry.etag
        && let Ok(val) = HeaderValue::from_str(etag)
    {
        req.headers_mut().insert(IF_NONE_MATCH, val);
    }
    if let Some(lm) = &entry.last_modified
        && let Ok(val) = HeaderValue::from_str(lm)
    {
        req.headers_mut().insert(IF_MODIFIED_SINCE, val);
    }
    req
}

/// Merges a `304 Not Modified` response into an existing cached entry per RFC 9111 §4.3.4,
/// preserving multi-value headers, updating `Cache-Tag`/`Vary`, and returning `None` if the `304`
/// marks the entry non-cacheable (H-3).
#[allow(clippy::too_many_arguments)]
fn merge_304_entry(
    old: &CachedEntry,
    resp_headers: &HeaderMap,
    req_headers: &HeaderMap,
    req_has_authorization: bool,
    max_object_bytes: usize,
    rules: &RouteCacheRules,
    req_started_secs: u64,
    now_secs: u64,
) -> Option<CachedEntry> {
    let mut merged_map = old.to_header_map();
    let mut clean_304 = HeaderMap::with_capacity(resp_headers.len());
    copy_end_to_end_headers(resp_headers, &mut clean_304, false);

    // Collect unique non-framing header names present in the 304 response, remove old occurrences
    // once, then append all 304 values (preserves multi-value Cache-Control / Set-Cookie, H-3).
    for name in clean_304.keys() {
        let lower = name.as_str();
        if matches!(lower, "content-length" | "content-range" | "x-cache") {
            continue;
        }
        merged_map.remove(name);
        for val in clean_304.get_all(name) {
            merged_map.append(name.clone(), val.clone());
        }
    }

    let status = StatusCode::from_u16(old.status).unwrap_or(StatusCode::OK);
    let policy = evaluate_response_cacheability(
        status,
        &merged_map,
        req_has_authorization,
        max_object_bytes,
        rules,
    )?;

    let secondary_key = build_secondary_key(&old.upstream_id, &policy.vary_headers, req_headers);
    let headers: Vec<(String, Vec<u8>)> = merged_map
        .iter()
        .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
        .collect();

    let initial_age_secs = compute_initial_age_secs(&merged_map, req_started_secs, now_secs);
    Some(CachedEntry {
        primary_key: old.primary_key.clone(),
        secondary_key,
        upstream_id: old.upstream_id.clone(),
        status: old.status,
        headers,
        body: old.body.clone(),
        stored_at_secs: now_secs,
        initial_age_secs,
        max_age_secs: policy.max_age_secs,
        stale_while_revalidate_secs: policy.stale_while_revalidate_secs,
        stale_if_error_secs: policy.stale_if_error_secs,
        must_revalidate: policy.must_revalidate,
        vary_headers: policy.vary_headers,
        etag: policy.etag,
        last_modified: policy.last_modified,
        tags: policy.tags,
    })
}

// Keep a large immutable response alive until the transport releases its
// last frame. Range responses deliberately copy only the requested bytes.
struct CachedBody(Arc<CachedEntry>);

impl AsRef<[u8]> for CachedBody {
    fn as_ref(&self) -> &[u8] {
        &self.0.body
    }
}

fn serve_cached_entry(
    entry: &Arc<CachedEntry>,
    method: &Method,
    req_headers: &HeaderMap,
    now_secs: u64,
    x_cache: &'static str,
) -> Response<GateBody> {
    // Hits shortly after insertion are common. Avoid allocating a decimal
    // buffer for the single-digit ages on those responses.
    const DIGITS: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
    let mut headers = entry.to_header_map();
    let age = entry.age_secs(now_secs);
    let age_value = usize::try_from(age)
        .ok()
        .and_then(|n| DIGITS.get(n))
        .map_or_else(
            || HeaderValue::from(age),
            |digit| HeaderValue::from_static(digit),
        );
    headers.insert(AGE, age_value);

    // Client conditional `If-None-Match` -> 304 Not Modified (weak comparison per RFC 9110 §13.1.2).
    if let (Some(inm), Some(etag)) = (
        req_headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()),
        entry.etag.as_deref(),
    ) && etag_matches_list(inm, etag)
    {
        let mut resp = Response::new(GateBody::empty());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        headers.remove(CONTENT_LENGTH);
        *resp.headers_mut() = headers;
        insert_x_cache(&mut resp, x_cache);
        return resp;
    }

    // Client `Range` (+ optional `If-Range` using STRONG ETag comparison per RFC 9110 §13.1.5, H-5).
    // RFC 9110 §14.2: Range requests are defined only for `GET`, never `HEAD`.
    if *method == Method::GET
        && entry.status == 200
        && let Some(range_hdr) = req_headers.get(RANGE).and_then(|v| v.to_str().ok())
    {
        let if_range_ok = match req_headers.get(IF_RANGE).and_then(|v| v.to_str().ok()) {
            None => true,
            Some(ir) => {
                entry.etag.as_deref().is_some_and(|e| strong_etag_eq(e, ir))
                    || entry
                        .last_modified
                        .as_deref()
                        .is_some_and(|lm| lm.trim() == ir.trim())
            }
        };
        if if_range_ok {
            let total = entry.body.len();
            match parse_single_byte_range(range_hdr, total) {
                RangeParseResult::Satisfiable(start, end_inclusive) => {
                    let slice = &entry.body[start..=end_inclusive];
                    if let Ok(cr) =
                        HeaderValue::from_str(&format!("bytes {start}-{end_inclusive}/{total}"))
                    {
                        headers.insert(CONTENT_RANGE, cr);
                    }
                    headers.insert(CONTENT_LENGTH, HeaderValue::from(slice.len()));
                    let body = GateBody::full(Bytes::copy_from_slice(slice));
                    let mut resp = Response::new(body);
                    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                    *resp.headers_mut() = headers;
                    insert_x_cache(&mut resp, x_cache);
                    return resp;
                }
                RangeParseResult::Unsatisfiable => {
                    let mut resp = Response::new(GateBody::empty());
                    *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                    if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total}")) {
                        resp.headers_mut().insert(CONTENT_RANGE, cr);
                    }
                    insert_x_cache(&mut resp, x_cache);
                    return resp;
                }
                RangeParseResult::Ignore => {}
            }
        }
    }

    // RFC 9110 §8.6: MUST NOT send `Content-Length` in a `204 No Content` response (L-1).
    if entry.status == 204 {
        headers.remove(CONTENT_LENGTH);
    } else {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(entry.body.len()));
    }
    let body = if *method == Method::HEAD || entry.status == 204 {
        GateBody::empty()
    } else if entry.body.len() >= 4096 && entry.approx_bytes() <= entry.body.len().saturating_mul(2)
    {
        GateBody::full(Bytes::from_owner(CachedBody(Arc::clone(entry))))
    } else {
        GateBody::full(Bytes::copy_from_slice(&entry.body))
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::from_u16(entry.status).unwrap_or(StatusCode::OK);
    *resp.headers_mut() = headers;
    insert_x_cache(&mut resp, x_cache);
    resp
}

/// Result of parsing a single HTTP `Range: bytes=...` header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeParseResult {
    /// Valid inclusive byte range `(start, end_inclusive)`.
    Satisfiable(usize, usize),
    /// Syntactically valid `bytes=` range outside the resource length (`416`).
    Unsatisfiable,
    /// Multi-range or unrecognized unit: serve the full representation (`200`).
    Ignore,
}

/// Parses a single `Range: bytes=start-end`, `bytes=start-`, or `bytes=-suffix` header.
pub fn parse_single_byte_range(header: &str, total_len: usize) -> RangeParseResult {
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return RangeParseResult::Ignore;
    };
    if spec.contains(',') {
        return RangeParseResult::Ignore;
    }
    if total_len == 0 {
        return RangeParseResult::Unsatisfiable;
    }
    let Some((start_str, end_str)) = spec.trim().split_once('-') else {
        return RangeParseResult::Ignore;
    };
    if start_str.is_empty() {
        let Ok(suffix) = end_str.parse::<usize>() else {
            return RangeParseResult::Ignore;
        };
        if suffix == 0 {
            return RangeParseResult::Unsatisfiable;
        }
        let start = total_len.saturating_sub(suffix);
        return RangeParseResult::Satisfiable(start, total_len - 1);
    }
    let Ok(start) = start_str.parse::<usize>() else {
        return RangeParseResult::Ignore;
    };
    if start >= total_len {
        return RangeParseResult::Unsatisfiable;
    }
    let end = if end_str.is_empty() {
        total_len - 1
    } else {
        let Ok(e) = end_str.parse::<usize>() else {
            return RangeParseResult::Ignore;
        };
        if e < start {
            return RangeParseResult::Unsatisfiable;
        }
        e.min(total_len - 1)
    };
    RangeParseResult::Satisfiable(start, end)
}

/// Strong `ETag` comparison per RFC 9110 §8.8.3.2 & §13.1.5 (required for `If-Range`; weak `W/`
/// `ETags` NEVER match).
pub fn strong_etag_eq(a: &str, b: &str) -> bool {
    let a = a.trim();
    let b = b.trim();
    a.starts_with('"')
        && a.ends_with('"')
        && a.len() >= 2
        && !a.starts_with("W/")
        && !a.starts_with("w/")
        && a == b
}

/// Weak-comparison `If-None-Match` matcher per RFC 9110 §13.1.2.
pub fn etag_matches_list(if_none_match: &str, current_etag: &str) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    let norm_cur = current_etag
        .trim()
        .strip_prefix("W/")
        .unwrap_or(current_etag.trim());
    trimmed.split(',').any(|candidate| {
        let c = candidate.trim();
        let norm_c = c.strip_prefix("W/").unwrap_or(c);
        norm_c == norm_cur
    })
}

fn insert_x_cache(resp: &mut Response<GateBody>, value: &'static str) {
    resp.headers_mut().insert(
        HeaderName::from_static("x-cache"),
        HeaderValue::from_static(value),
    );
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn cache_fixture(memory: usize, dir: Option<PathBuf>, disk: u64) -> HierarchicalCacheSpec {
        HierarchicalCacheSpec {
            id: "test".into(),
            memory_max_bytes: memory,
            disk_dir: dir,
            disk_max_bytes: disk,
            max_object_bytes: 1 << 20,
            collapsed_forwarding: true,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        }
    }

    fn object(pk: &str, value: u8, len: usize) -> Arc<CachedEntry> {
        Arc::new(CachedEntry {
            primary_key: pk.into(),
            secondary_key: build_secondary_key("origin", &[], &HeaderMap::new()),
            upstream_id: "origin".into(),
            status: 200,
            headers: vec![],
            body: vec![value; len],
            stored_at_secs: 1,
            initial_age_secs: 0,
            max_age_secs: 300,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vec![],
            etag: None,
            last_modified: None,
            tags: vec![],
        })
    }

    #[test]
    fn l1_counts_capacity_handles_overwrites_and_releases_purged_queue() {
        let cache = HierarchicalCache::new(cache_fixture(32768, None, 0)).expect("cache");
        let keys: Vec<_> = (0..6)
            .map(|i| format!("https://site/{i}/{}", "k".repeat(1900)))
            .collect();
        for i in 0..512usize {
            let pk = &keys[i % keys.len()];
            let obj = object(pk, 1, 64);
            cache.put(pk, &obj.secondary_key, Arc::clone(&obj));
            assert!(cache.usage_bytes().0 <= 32768);
        }
        let pk = &keys[0];
        let mut oversized = object(pk, 2, 32);
        let changed = Arc::make_mut(&mut oversized);
        changed.tags.push(String::with_capacity(32768));
        cache.put(pk, &oversized.secondary_key, Arc::clone(&oversized));
        assert!(cache.get(pk, &oversized.secondary_key).is_none());
        assert_eq!(cache.purge_entries(&PurgeMode::Prefix, "site/"), 5);
        let state = cache.state.lock().expect("state");
        assert!(state.order.is_empty() && state.buckets.is_empty());
        assert_eq!(
            (state.live_entries, state.current_bytes, state.stale_bytes),
            (0, 0, 0)
        );
    }

    #[test]
    fn distributed_purge_event_reaches_another_cache_instance() {
        static TEMP_ID: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "gateaegis-distributed-purge-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("purge bus dir");
        let mut spec = cache_fixture(32 * 1024, None, 0);
        spec.id = "distributed".into();
        spec.distributed_purge_dir = Some(dir.clone());
        let first = HierarchicalCache::new(spec.clone()).expect("first cache");
        let second = HierarchicalCache::new(spec).expect("second cache");
        let entry = object("site.example/item", 7, 32);
        let other = object("site.example/other", 8, 32);
        first.put(
            "site.example/item",
            &entry.secondary_key,
            Arc::clone(&entry),
        );
        second.put(
            "site.example/item",
            &entry.secondary_key,
            Arc::clone(&entry),
        );
        first.put(
            "site.example/other",
            &other.secondary_key,
            Arc::clone(&other),
        );
        second.put(
            "site.example/other",
            &other.secondary_key,
            Arc::clone(&other),
        );
        assert!(
            second
                .get("site.example/item", &entry.secondary_key)
                .is_some()
        );

        assert_eq!(
            first.purge_entries(&PurgeMode::Exact, "site.example/item"),
            1
        );
        assert_eq!(
            first.purge_entries(&PurgeMode::Exact, "site.example/other"),
            1
        );
        assert!(
            second
                .get("site.example/item", &entry.secondary_key)
                .is_none()
        );
        assert!(
            second
                .get("site.example/other", &other.secondary_key)
                .is_none()
        );
        assert!(
            std::fs::read_dir(&dir)
                .expect("read purge bus")
                .flatten()
                .any(|item| item
                    .file_name()
                    .to_string_lossy()
                    .starts_with("purge-head-"))
        );
        assert!(
            first
                .try_purge(&PurgeMode::Tag, &"\\n".repeat(40_000))
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cached_age_matches_elapsed_seconds_for_small_and_large_values() {
        let obj = object("tiny", 42, 32);
        for age in [0, 1, 9, 10, 255, 3600, u64::MAX - 1] {
            let response =
                serve_cached_entry(&obj, &Method::GET, &HeaderMap::new(), age + 1, "HIT");
            assert_eq!(response.headers()[AGE], age.to_string());
            assert_eq!(response.headers()[CONTENT_LENGTH], "32");
        }
    }

    #[tokio::test]
    async fn full_hit_shares_large_body_but_small_range_and_head_do_not_pin_it() {
        let obj = object("https://a/key", 42, 32768);
        let req = HeaderMap::new();
        let full = serve_cached_entry(&obj, &Method::GET, &req, 2, "HIT");
        let head = serve_cached_entry(&obj, &Method::HEAD, &req, 2, "HIT");
        let mut range = HeaderMap::new();
        range.insert(RANGE, HeaderValue::from_static("bytes=2-4"));
        let partial = serve_cached_entry(&obj, &Method::GET, &range, 2, "HIT");
        assert_eq!(Arc::strong_count(&obj), 2);
        let owner = Arc::downgrade(&obj);
        drop(obj);
        let bytes = full.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(bytes.as_ref(), vec![42; 32768]);
        drop(bytes);
        assert!(owner.upgrade().is_none());
        assert!(
            head.into_body()
                .collect()
                .await
                .expect("head")
                .to_bytes()
                .is_empty()
        );
        assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            partial
                .into_body()
                .collect()
                .await
                .expect("range")
                .to_bytes()
                .as_ref(),
            &[42; 3]
        );
    }

    #[test]
    fn failed_unlink_stays_hidden_charged_and_retryable() {
        let dir = std::env::temp_dir().join(format!(
            "ga-unlink-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let cache =
            HierarchicalCache::new(cache_fixture(4096, Some(dir.clone()), 10000)).expect("cache");
        let pk = "https://site/entry";
        let entry = object(pk, 4, 6000);
        let sk = &entry.secondary_key;
        cache.put(pk, sk, Arc::clone(&entry));
        let usage = cache.usage_bytes();
        assert!(usage.1 > 0);
        let path = dir.join(format!(
            "{}.cache",
            cache.l2_file_stem(&hash_l2_key(pk, sk))
        ));
        let saved = dir.join("saved");
        std::fs::rename(&path, &saved).expect("save");
        std::fs::create_dir(&path).expect("simulate failed unlink");
        let other = object("https://site/other", 5, 6000);
        // A failed capacity eviction and an explicit purge must both keep
        // the old metadata. A second write cannot spend the same bytes.
        cache.put(&other.primary_key, sk, Arc::clone(&other));
        assert!(cache.get(&other.primary_key, sk).is_none());
        assert_eq!(cache.usage_bytes(), usage);
        assert_eq!(cache.purge_entries(&PurgeMode::Exact, pk), 0);
        cache.put(&other.primary_key, sk, Arc::clone(&other));
        assert_eq!(cache.usage_bytes(), usage);
        assert!(cache.get(&other.primary_key, sk).is_none());
        cache.evict_variant(pk, sk);
        cache.put(pk, sk, Arc::clone(&entry));
        assert_eq!(cache.usage_bytes(), usage);
        std::fs::remove_dir(&path).expect("unblock");
        std::fs::rename(&saved, &path).expect("restore");
        assert_eq!(cache.usage_bytes(), usage);
        assert!(cache.get(pk, sk).is_none());
        assert_eq!(cache.purge_entries(&PurgeMode::Exact, pk), 1);
        assert_eq!(cache.usage_bytes(), (0, 0));
        cache.put(&other.primary_key, sk, Arc::clone(&other));
        assert_eq!(
            cache
                .get(&other.primary_key, sk)
                .expect("room after retry")
                .body,
            other.body
        );
        assert_eq!(
            cache.purge_entries(&PurgeMode::Exact, &other.primary_key),
            1
        );
        std::fs::remove_dir(dir).expect("purged");
    }

    #[tokio::test]
    async fn disk_commit_fences_stale_promotion_older_writer_purge_and_retired_generation() {
        let dir = std::env::temp_dir().join(format!(
            "gateaegis-index-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let spec = cache_fixture(4096, Some(dir.clone()), 10000);
        let cache = Arc::new(HierarchicalCache::new(spec.clone()).expect("cache"));
        let pk = "https://site/entry";
        let v1 = object(pk, 1, 6000);
        let v2 = object(pk, 2, 6000);
        let sk = &v1.secondary_key;
        let epoch = cache.purge_epoch.load(Ordering::Acquire);
        cache.put(pk, sk, Arc::clone(&v1));
        let key = cache
            .state
            .lock()
            .expect("lock")
            .l2_index
            .variants(pk)
            .next()
            .expect("indexed")
            .0;
        let delayed = cache.store_l1(pk, sk, &v1, epoch).expect("first");
        cache.put(pk, sk, Arc::clone(&v2));
        assert!(cache.promote(key, Arc::clone(&v1), None).is_none());
        assert!(
            cache
                .lookup_matching_variant_async("other", pk, &HeaderMap::new())
                .await
                .is_none()
        );
        let hit = cache
            .lookup_matching_variant_async("origin", pk, &HeaderMap::new())
            .await
            .expect("L2");
        assert_eq!(hit.body, v2.body);
        let other = object("https://site/other", 3, 6000);
        cache.put(&other.primary_key, sk, Arc::clone(&other));
        cache.write_l2_entry(&v1, epoch, None, delayed);
        assert!(cache.get(pk, sk).is_none());
        let pending = cache.store_l1(pk, sk, &v1, epoch).expect("pending");
        assert_eq!(cache.purge_entries(&PurgeMode::Prefix, "site/"), 1);
        cache.write_l2_entry(&v1, epoch, None, pending);
        assert!(cache.store_l1(pk, sk, &v1, epoch).is_none());
        assert_eq!(cache.usage_bytes(), (0, 0));
        assert_eq!(std::fs::read_dir(&dir).expect("empty").count(), 0);
        let new_epoch = cache.purge_epoch.load(Ordering::Acquire);
        let pending = cache.store_l1(pk, sk, &v1, new_epoch).expect("drain");
        let next = Arc::new(HierarchicalCache::new_for_reload(spec.clone(), true).expect("reload"));
        cache.put(&other.primary_key, sk, Arc::clone(&other));
        cache.retire_disk(Some(&next));
        assert!(next.get(&other.primary_key, sk).is_none());
        assert_eq!(next.purge_entries(&PurgeMode::Exact, &other.primary_key), 1);
        next.put(pk, sk, Arc::clone(&v2));
        cache.write_l2_entry(&v1, new_epoch, None, pending);
        cache.purge_entries(&PurgeMode::Exact, pk);
        assert_eq!(next.get(pk, sk).expect("after reload").body, v2.body);
        let cold = HierarchicalCache::new(spec).expect("restart");
        assert_eq!(cold.get(pk, sk).expect("restart hit").body, v2.body);
        assert_eq!(cold.purge_entries(&PurgeMode::Exact, pk), 1);
        std::fs::remove_dir(dir).expect("empty after purge");
    }

    #[test]
    fn cache_directive_quotes_repeated_values_and_dates() {
        let mut headers = HeaderMap::new();
        headers.append(
            CACHE_CONTROL,
            HeaderValue::from_static(r#"Private="abc\", max-age=17, no-store", no-CACHE="X-Test""#),
        );
        headers.append(
            CACHE_CONTROL,
            HeaderValue::from_static("S-MaxAge=42, stale-if-error=6"),
        );
        let cc = parse_cache_control(&headers);
        assert!(cc.private && cc.no_cache && !cc.no_store);
        assert_eq!(cc.max_age, None);
        assert_eq!(cc.s_maxage, Some(42));
        assert_eq!(cc.stale_if_error, 6);
        assert_eq!(
            parse_imf_fixdate_unix("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            parse_imf_fixdate_unix("Sun, 06 Nov 12345 08:49:37 GMT"),
            None
        );
    }

    #[test]
    fn normalizes_accept_encoding_to_finite_set() {
        let mut h = HeaderMap::new();
        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, br;q=0.9"),
        );
        assert_eq!(normalize_accept_encoding(&h), "br");

        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("zstd, br, gzip"));
        assert_eq!(normalize_accept_encoding(&h), "zstd");

        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("br;q=0, gzip"));
        assert_eq!(normalize_accept_encoding(&h), "gzip");

        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("weird-custom"));
        assert_eq!(normalize_accept_encoding(&h), "identity");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn streaming_fill_shares_only_matching_fresh_complete_responses() {
        use http_body::Frame;
        use tokio::time::{Duration, timeout};
        for case in [
            "complete",
            "truncated",
            "purged",
            "cancel",
            "overrun",
            "trailers",
            "slow",
        ] {
            let cache =
                Arc::new(HierarchicalCache::new(cache_fixture(4096, None, 0)).expect("cache"));
            let (_stop, shutdown) = watch::channel(false);
            let rules = RouteCacheRules {
                streaming_fill: true,
                ..RouteCacheRules::default()
            };
            let (source, upstream) = ResponsePipe::channel();
            let origin = Mutex::new(Some(upstream));
            let request = |language: &str| {
                Request::get("/item")
                    .header("accept-language", language)
                    .body(RequestBody::empty(0))
                    .expect("request")
            };
            let leader = cache
                .handle_cached_request_with_rules(
                    "backend",
                    "http",
                    "site",
                    "/item",
                    None,
                    &rules,
                    request("en"),
                    shutdown.clone(),
                    |_| {
                        let body = origin
                            .lock()
                            .expect("lock")
                            .take()
                            .expect("one origin call");
                        async move {
                            Response::builder()
                                .header(CONTENT_LENGTH, 6)
                                .header(VARY, "accept-language")
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(body)
                                .expect("response")
                        }
                    },
                )
                .await;
            let follow = |lang: &str| {
                cache.handle_cached_request_with_rules(
                    "backend",
                    "http",
                    "site",
                    "/item",
                    None,
                    &rules,
                    request(lang),
                    shutdown.clone(),
                    |_| async {
                        Response::builder()
                            .status(418)
                            .body(GateBody::empty())
                            .expect("fallback")
                    },
                )
            };
            source
                .reserve()
                .await
                .expect("slot")
                .send(Ok(Frame::data(Bytes::from_static(b"abc"))));
            let wait = Duration::from_secs(2);
            let mismatch = timeout(wait, follow("fr")).await.expect("vary bypass");
            assert_eq!(mismatch.status(), 418);
            let follower = timeout(wait, follow("en")).await.expect("stream ready");
            assert_eq!(follower.headers()["x-cache"], "FILL");
            let slow = if case == "slow" {
                Some(follow("en").await)
            } else {
                None
            };
            let mut body = follower.into_body();
            let first = timeout(wait, body.frame())
                .await
                .expect("first before EOF")
                .expect("frame")
                .expect("ok");
            assert_eq!(first.data_ref().expect("data").as_ref(), b"ab");
            if case == "cancel" {
                drop(leader);
                assert!(
                    timeout(wait, body.collect())
                        .await
                        .expect("cancel")
                        .is_err()
                );
                continue;
            }
            if case == "purged" {
                cache.purge_entries(&PurgeMode::Exact, "http://site/item");
                assert_eq!(
                    timeout(wait, follow("en"))
                        .await
                        .expect("epoch bypass")
                        .status(),
                    418
                );
            }
            if case != "truncated" {
                source.reserve().await.expect("slot").send(Ok(match case {
                    "overrun" => Frame::data(Bytes::from_static(b"defg")),
                    "trailers" => Frame::trailers(HeaderMap::new()),
                    _ => Frame::data(Bytes::from_static(b"def")),
                }));
            }
            drop(source);
            let _ = leader.into_body().collect().await;
            let rest = timeout(wait, body.collect()).await.expect("terminal");
            drop(slow);
            if matches!(case, "truncated" | "overrun" | "trailers") {
                assert!(rest.is_err());
            } else {
                assert_eq!(rest.expect("completed stream").to_bytes().as_ref(), b"cdef");
            }
            if matches!(case, "complete" | "slow") {
                assert_eq!(follow("en").await.headers()["x-cache"], "HIT");
            } else {
                assert_eq!(follow("en").await.status(), 418);
            }
        }
    }

    #[tokio::test]
    async fn stalled_tee_releases_both_queues_and_unblocks_followers_on_cancel() {
        use crate::body::BodyError;
        use http_body::Frame;

        for force in [false, true] {
            let cache = Arc::new(
                HierarchicalCache::new(HierarchicalCacheSpec {
                    id: "test".into(),
                    memory_max_bytes: 4096,
                    disk_dir: None,
                    disk_max_bytes: 0,
                    max_object_bytes: 1024,
                    collapsed_forwarding: true,
                    max_vary_variants: 4,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
                    distributed_purge_dir: None,
                })
                .expect("cache"),
            );
            let (tx, mut follower) = watch::channel(CoalesceOutcome::InFlight);
            let guard = OwnedCoalesceGuard {
                cache: Arc::clone(&cache),
                key: "key".into(),
                tx: Some(tx),
            };
            let (stop, shutdown) = watch::channel(false);
            let (source, upstream) = ResponsePipe::channel();
            let mut resp = Response::new(upstream);
            resp.headers_mut().insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60"),
            );
            let body = cache
                .tee_or_bypass(
                    "origin".into(),
                    "key".into(),
                    &Method::GET,
                    &HeaderMap::new(),
                    false,
                    &RouteCacheRules::default(),
                    resp,
                    Some(guard),
                    unix_now_secs(),
                    0,
                    0,
                    shutdown.clone(),
                )
                .into_body();
            let owner: Arc<[u8]> = Arc::from(&b"payload"[..]);
            let token = Arc::clone(&owner);
            let (ready, full) = tokio::sync::oneshot::channel();
            let producer = tokio::spawn(async move {
                let mut shutdown = shutdown;
                let transfer = async {
                    for _ in 0..4 {
                        let slot = source.reserve().await?;
                        slot.send(Ok(Frame::data(Bytes::from_owner(Arc::clone(&token)))));
                    }
                    ready.send(()).expect("observer");
                    let _slot = source.reserve().await?;
                    Err(BodyError::Stream("unexpected fifth frame".into()))
                };
                source.forward(&mut shutdown, transfer).await
            });
            let bound = std::time::Duration::from_secs(2);
            tokio::time::timeout(bound, full)
                .await
                .expect("both queues filled")
                .expect("ready");
            assert!(!producer.is_finished());
            if force {
                stop.send(true).expect("stop");
                tokio::time::timeout(bound, follower.changed())
                    .await
                    .expect("blocked follower")
                    .expect("signal");
                assert!(body.collect().await.is_err());
            } else {
                drop(body);
                tokio::time::timeout(bound, follower.changed())
                    .await
                    .expect("blocked follower")
                    .expect("signal");
            }
            assert!(
                !tokio::time::timeout(bound, producer)
                    .await
                    .expect("blocked source")
                    .expect("join")
            );
            assert!(matches!(*follower.borrow(), CoalesceOutcome::Bypass));
            assert!(cache.state.lock().expect("state").buckets.is_empty());
            assert_eq!(Arc::strong_count(&owner), 1);
        }
    }

    #[test]
    fn enforces_rfc9111_non_cacheable_rules_parameterized_private_and_strong_etag() {
        let no_rules = RouteCacheRules::default();
        let mut h = HeaderMap::new();
        h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60"),
        );
        assert!(
            evaluate_response_cacheability(StatusCode::OK, &h, false, 1024, &no_rules).is_some()
        );

        // Regression for C-2: parameterized `private="X-User, Set-Cookie"` MUST NOT cache!
        h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("private=\"X-User, Set-Cookie\", max-age=300"),
        );
        assert!(
            evaluate_response_cacheability(StatusCode::OK, &h, false, 1024, &no_rules).is_none()
        );

        h.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60"),
        );
        h.insert(SET_COOKIE, HeaderValue::from_static("sid=abc"));
        assert!(
            evaluate_response_cacheability(StatusCode::OK, &h, false, 1024, &no_rules).is_none()
        );

        h.remove(SET_COOKIE);
        h.insert(VARY, HeaderValue::from_static("*"));
        assert!(
            evaluate_response_cacheability(StatusCode::OK, &h, false, 1024, &no_rules).is_none()
        );

        // Regression for H-5: `strong_etag_eq` rejects weak `W/` ETags for `If-Range`.
        assert!(strong_etag_eq("\"v1\"", "\"v1\""));
        assert!(!strong_etag_eq("W/\"v1\"", "W/\"v1\""));
        assert!(!strong_etag_eq("W/\"v1\"", "\"v1\""));

        assert_eq!(
            parse_single_byte_range("bytes=0-3", 10),
            RangeParseResult::Satisfiable(0, 3)
        );
        assert_eq!(
            parse_single_byte_range("bytes=-4", 10),
            RangeParseResult::Satisfiable(6, 9)
        );
        assert_eq!(
            parse_single_byte_range("bytes=20-30", 10),
            RangeParseResult::Unsatisfiable
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn l1_and_encrypted_l2_roundtrip_and_tag_purge() {
        let tmp = std::env::temp_dir().join(format!(
            "gateaegis-cache-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp);

        let cache = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "test".into(),
            memory_max_bytes: 4096,
            disk_dir: Some(tmp.clone()),
            disk_max_bytes: 1_048_576,
            max_object_bytes: 4096,
            collapsed_forwarding: true,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("init cache");

        let entry = Arc::new(CachedEntry {
            primary_key: "site.example/asset.js".into(),
            secondary_key: "sec-1".into(),
            upstream_id: "origin".into(),
            status: 200,
            headers: vec![("content-type".into(), b"application/javascript".to_vec())],
            body: b"console.log('pqc');".to_vec(),
            stored_at_secs: unix_now_secs(),
            initial_age_secs: 0,
            max_age_secs: 300,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vec!["accept-encoding".into()],
            etag: Some("\"v1\"".into()),
            last_modified: None,
            tags: vec!["release-1".into()],
        });
        // Regression for M-1: at `age == max_age_secs` with `swr == 0`, freshness MUST be Expired.
        assert_eq!(
            entry.freshness(entry.stored_at_secs + 300),
            FreshnessState::Expired
        );

        cache.put("site.example/asset.js", "sec-1", entry);

        // Verify disk file is encrypted (`GAE2` magic, plaintext NOT visible on disk).
        let files: Vec<_> = std::fs::read_dir(&tmp)
            .expect("dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(files.len(), 1);
        let raw_disk = std::fs::read(files[0].path()).expect("read disk");
        assert_eq!(&raw_disk[..4], L2_MAGIC_ENCRYPTED);
        assert!(!raw_disk.windows(11).any(|w| w == b"console.log"));

        // Clear L1 manually and verify L2 decrypts and promotes back into L1.
        {
            let mut g = cache.state.lock().expect("lock");
            g.buckets.clear();
            g.live_entries = 0;
            g.current_bytes = 0;
        }
        let fetched = cache.get("site.example/asset.js", "sec-1").expect("l2 hit");
        assert_eq!(&fetched.body, b"console.log('pqc');");

        // Tag purge removes both L1 and L2.
        assert_eq!(cache.purge_entries(&PurgeMode::Tag, "release-1"), 1);
        assert!(cache.get("site.example/asset.js", "sec-1").is_none());

        // Explicit AEAD tamper, truncation, and AAD-swap rejection tests.
        let entry2 = Arc::new(CachedEntry {
            primary_key: "site.example/aead.js".into(),
            secondary_key: "sec-aead".into(),
            upstream_id: "origin".into(),
            status: 200,
            headers: vec![("content-type".into(), b"text/plain".to_vec())],
            body: b"secret-l2-body".to_vec(),
            stored_at_secs: unix_now_secs(),
            initial_age_secs: 0,
            max_age_secs: 300,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: None,
            last_modified: None,
            tags: Vec::new(),
        });
        cache.put("site.example/aead.js", "sec-aead", entry2);
        let stem = cache.l2_file_stem(&hash_l2_key("site.example/aead.js", "sec-aead"));
        let disk_path = tmp.join(format!("{stem}.cache"));
        let orig_bytes = std::fs::read(&disk_path).expect("read aead");

        // 1. Flip a ciphertext byte -> MUST fail decryption cleanly.
        let mut tampered = orig_bytes.clone();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        assert!(decode_l2_envelope(&tampered, &stem, cache.l2_cipher.as_deref()).is_none());

        // 2. Truncated file -> MUST fail decryption cleanly.
        assert!(decode_l2_envelope(&orig_bytes[..18], &stem, cache.l2_cipher.as_deref()).is_none());

        // 3. Wrong AAD (swapped filename stem) -> MUST fail AEAD authentication!
        assert!(
            decode_l2_envelope(&orig_bytes, "enc-wrong-stem", cache.l2_cipher.as_deref()).is_none()
        );

        // RFC 9111 §4.2.3 initial Age calculation & §5.2.2.10 s-maxage revalidation check.
        let mut age_hdrs = HeaderMap::new();
        age_hdrs.insert(AGE, HeaderValue::from_static("55"));
        age_hdrs.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, s-maxage=60"),
        );
        let init_age = compute_initial_age_secs(&age_hdrs, 1_000, 1_002);
        assert_eq!(init_age, 57);
        let pol = evaluate_response_cacheability(
            StatusCode::OK,
            &age_hdrs,
            false,
            1024,
            &RouteCacheRules::default(),
        )
        .expect("s-maxage cacheable");
        assert!(pol.must_revalidate, "s-maxage must imply proxy-revalidate");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    async fn external_evict_prunes_variant_order_and_purge_fences_l1_promotion() {
        #[derive(Default)]
        struct MemExt {
            entries: Mutex<HashMap<(String, String), Arc<CachedEntry>>>,
        }
        impl CacheStorage for MemExt {
            fn get(&self, primary_key: &str, secondary_key: &str) -> Option<Arc<CachedEntry>> {
                self.entries
                    .lock()
                    .ok()?
                    .get(&(primary_key.to_string(), secondary_key.to_string()))
                    .cloned()
            }
            fn put(&self, primary_key: &str, secondary_key: &str, entry: Arc<CachedEntry>) {
                if let Ok(mut g) = self.entries.lock() {
                    g.insert((primary_key.to_string(), secondary_key.to_string()), entry);
                }
            }
            fn purge(&self, mode: &PurgeMode, target: &str) -> usize {
                let Ok(mut g) = self.entries.lock() else {
                    return 0;
                };
                let before = g.len();
                g.retain(|(pk, _), _| match mode {
                    PurgeMode::Exact => !primary_key_matches_exact(pk, target),
                    PurgeMode::Prefix => !primary_key_matches_prefix(pk, target),
                    PurgeMode::Tag => true,
                });
                before.saturating_sub(g.len())
            }
        }

        let ext = Arc::new(MemExt::default());
        let coord = Arc::new(ExternalStorageCoordinator::new());
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "ext-test".into(),
                memory_max_bytes: 256 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("cache")
            .with_external_storage_coordinated(
                Arc::clone(&ext) as Arc<dyn CacheStorage>,
                Arc::clone(&coord),
            ),
        );

        let sk = build_secondary_key("origin", &[], &HeaderMap::new());
        for i in 0..8 {
            let pk = format!("http://ext.test/item-{i}");
            let entry = Arc::new(CachedEntry {
                primary_key: pk.clone(),
                secondary_key: sk.clone(),
                upstream_id: "origin".into(),
                status: 200,
                headers: Vec::new(),
                body: b"ok".to_vec(),
                stored_at_secs: unix_now_secs(),
                initial_age_secs: 0,
                max_age_secs: 60,
                stale_while_revalidate_secs: 0,
                stale_if_error_secs: 0,
                must_revalidate: false,
                vary_headers: Vec::new(),
                etag: None,
                last_modified: None,
                tags: Vec::new(),
            });
            let e1 = cache.purge_epoch.load(Ordering::Acquire);
            let e2 = coord.current_epoch();
            cache
                .put_async_fenced(pk.clone(), sk.clone(), entry, e1, e2)
                .await;
            cache.evict_variant(&pk, &sk);
        }
        {
            let guard = cache.state.lock().expect("state");
            assert!(
                guard.external_variants.is_empty(),
                "evict_variant must clear external_variants"
            );
            assert!(
                guard.external_variant_order.is_empty(),
                "evict_variant must also prune external_variant_order"
            );
        }

        // Verify concurrent purge + external lookup serialization AND cross-generation L1/write
        // invalidation when two generations share the same `ExternalStorageCoordinator`.
        let pk = "http://ext.test/race";
        let make_entry = |body: &[u8]| {
            Arc::new(CachedEntry {
                primary_key: pk.into(),
                secondary_key: sk.clone(),
                upstream_id: "origin".into(),
                status: 200,
                headers: Vec::new(),
                body: body.to_vec(),
                stored_at_secs: unix_now_secs(),
                initial_age_secs: 0,
                max_age_secs: 60,
                stale_while_revalidate_secs: 0,
                stale_if_error_secs: 0,
                must_revalidate: false,
                vary_headers: Vec::new(),
                etag: None,
                last_modified: None,
                tags: Vec::new(),
            })
        };

        let gen2 = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "ext-test".into(),
                memory_max_bytes: 512 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("gen2")
            .with_external_storage_coordinated(
                Arc::clone(&ext) as Arc<dyn CacheStorage>,
                Arc::clone(&coord),
            ),
        );

        // Populate Gen 1 (both L1 and external) and capture epochs for an in-flight Gen 1 writer.
        let gen1_e1 = cache.purge_epoch.load(Ordering::Acquire);
        let gen1_ext_e = coord.current_epoch();
        cache
            .put_async_fenced(
                pk.into(),
                sk.clone(),
                make_entry(b"v1"),
                gen1_e1,
                gen1_ext_e,
            )
            .await;
        assert!(cache.get(pk, &sk).is_some());

        // Gen 2 purges the shared external storage concurrently with a Gen 1 lookup task.
        let c_lookup = Arc::clone(&cache);
        let c_purge = Arc::clone(&gen2);
        let (lookup_res, purge_count) = tokio::join!(
            tokio::spawn(async move {
                c_lookup
                    .lookup_matching_variant_async("origin", pk, &HeaderMap::new())
                    .await
            }),
            tokio::task::spawn_blocking(move || c_purge.purge_entries(&PurgeMode::Exact, pk)),
        );
        let _ = lookup_res.expect("lookup join");
        assert!(purge_count.expect("purge join") >= 1);

        // 1. Sequential cross-generation purge A (Gen 2) -> purge B (Gen 1) BEFORE Gen 1 syncs:
        //    Gen 1 purging B must NOT overwrite `last_ext_epoch` and leave A orphaned in Gen 1 L1!
        let pk_a = "http://ext.test/key-a";
        let pk_b = "http://ext.test/key-b";
        let make_entry_for = |pk: &str, body: &[u8]| {
            Arc::new(CachedEntry {
                primary_key: pk.into(),
                secondary_key: sk.clone(),
                upstream_id: "origin".into(),
                status: 200,
                headers: Vec::new(),
                body: body.to_vec(),
                stored_at_secs: unix_now_secs(),
                initial_age_secs: 0,
                max_age_secs: 60,
                stale_while_revalidate_secs: 0,
                stale_if_error_secs: 0,
                must_revalidate: false,
                vary_headers: Vec::new(),
                etag: None,
                last_modified: None,
                tags: Vec::new(),
            })
        };
        let e1 = cache.purge_epoch.load(Ordering::Acquire);
        let ext_e = coord.current_epoch();
        cache
            .put_async_fenced(
                pk_a.into(),
                sk.clone(),
                make_entry_for(pk_a, b"A"),
                e1,
                ext_e,
            )
            .await;
        cache
            .put_async_fenced(
                pk_b.into(),
                sk.clone(),
                make_entry_for(pk_b, b"B"),
                e1,
                ext_e,
            )
            .await;
        assert!(cache.get(pk_a, &sk).is_some());
        assert!(cache.get(pk_b, &sk).is_some());

        // Gen 2 purges A; before Gen 1 reads anything, Gen 1 purges B.
        assert!(gen2.purge_entries(&PurgeMode::Exact, pk_a) >= 1);
        assert!(cache.purge_entries(&PurgeMode::Exact, pk_b) >= 1);
        assert!(
            cache.get(pk_a, &sk).is_none(),
            "local purge B must sync prior cross-gen purge A before advancing last_ext_epoch"
        );
        assert!(cache.get(pk_b, &sk).is_none());

        // 2. Empty-L1 controlled concurrent external lookup + purge via gate channel:
        //    hold `ext.get` open while purge waits on `coord.lock`, then verify L1 & ext stay empty.
        struct GatedExt {
            inner: Arc<MemExt>,
            entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl CacheStorage for GatedExt {
            fn get(&self, primary_key: &str, secondary_key: &str) -> Option<Arc<CachedEntry>> {
                if let Ok(mut tx) = self.entered.lock()
                    && let Some(sender) = tx.take()
                {
                    let _ = sender.send(());
                }
                if let Ok(mut rx) = self.release.lock()
                    && let Some(receiver) = rx.take()
                {
                    receiver
                        .recv_timeout(std::time::Duration::from_secs(2))
                        .expect("gated release signal");
                }
                self.inner.get(primary_key, secondary_key)
            }
            fn put(&self, primary_key: &str, secondary_key: &str, entry: Arc<CachedEntry>) {
                self.inner.put(primary_key, secondary_key, entry);
            }
            fn purge(&self, mode: &PurgeMode, target: &str) -> usize {
                self.inner.purge(mode, target)
            }
        }

        let (enter_tx, enter_rx) = std::sync::mpsc::channel();
        let (rel_tx, rel_rx) = std::sync::mpsc::channel();
        let gated_inner = Arc::new(MemExt::default());
        let gated_ext = Arc::new(GatedExt {
            inner: Arc::clone(&gated_inner),
            entered: Mutex::new(Some(enter_tx)),
            release: Mutex::new(Some(rel_rx)),
        });
        let gated_coord = Arc::new(ExternalStorageCoordinator::new());
        let gated_cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "gated".into(),
                memory_max_bytes: 256 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("gated")
            .with_external_storage_coordinated(
                Arc::clone(&gated_ext) as Arc<dyn CacheStorage>,
                Arc::clone(&gated_coord),
            ),
        );
        gated_inner.put(pk, &sk, make_entry(b"pre-purge"));
        // L1 is empty; lookup enters `ext.get` holding `coord.lock`, purge starts while lookup is
        // inside `ext.get`, then lookup releases and purge runs right after.
        let lookup_cache = Arc::clone(&gated_cache);
        let lookup_task = tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Handle::current();
            rt.block_on(lookup_cache.lookup_matching_variant_async("origin", pk, &HeaderMap::new()))
        });
        enter_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("lookup entered ext.get");
        // Verify lookup genuinely holds `coord.lock`, then spawn `purge_task` and wait until
        // `purge_task` is actively contending on `coord.lock` (`waiters >= 1`) before releasing.
        assert!(
            gated_coord.lock.try_lock().is_err(),
            "lookup must hold coord.lock during external read"
        );
        let purge_done = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let purge_cache = Arc::clone(&gated_cache);
        let purge_done_task = Arc::clone(&purge_done);
        let purge_task = tokio::task::spawn_blocking(move || {
            let n = purge_cache.purge_entries(&PurgeMode::Exact, pk);
            purge_done_task.store(true, Ordering::Release);
            n
        });
        let contention_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while gated_coord.waiters.load(Ordering::Acquire) == 0 {
            assert!(
                std::time::Instant::now() < contention_deadline,
                "timed out waiting for purge_task to contend on coord.lock"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            !purge_done.load(Ordering::Acquire),
            "purge must block on coord.lock until lookup releases"
        );
        let _ = rel_tx.send(());
        let _ = lookup_task.await.expect("lookup");
        assert!(purge_task.await.expect("purge") >= 1);
        assert!(
            gated_cache.get(pk, &sk).is_none(),
            "concurrent purge during external read must leave L1 empty"
        );
        assert!(gated_inner.get(pk, &sk).is_none());

        // 2b. Mid-purge concurrent read of unrelated key B: pause `purge(Exact, A)` inside
        //     `ext.purge` (after `coord.epoch` bumped, before `last_ext_epoch` updated), read B
        //     concurrently on the active generation, and verify B survives in both L1 and L2!
        struct GatedPurgeExt {
            inner: Arc<MemExt>,
            entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
            release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }
        impl CacheStorage for GatedPurgeExt {
            fn get(&self, primary_key: &str, secondary_key: &str) -> Option<Arc<CachedEntry>> {
                self.inner.get(primary_key, secondary_key)
            }
            fn put(&self, primary_key: &str, secondary_key: &str, entry: Arc<CachedEntry>) {
                self.inner.put(primary_key, secondary_key, entry);
            }
            fn purge(&self, mode: &PurgeMode, target: &str) -> usize {
                if let Ok(mut tx) = self.entered.lock()
                    && let Some(sender) = tx.take()
                {
                    let _ = sender.send(());
                }
                if let Ok(mut rx) = self.release.lock()
                    && let Some(receiver) = rx.take()
                {
                    receiver
                        .recv_timeout(std::time::Duration::from_secs(2))
                        .expect("gated release signal");
                }
                self.inner.purge(mode, target)
            }
        }
        let mid_dir = std::env::temp_dir().join(format!(
            "gateaegis-midpurge-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&mid_dir);
        let (mp_enter_tx, mp_enter_rx) = std::sync::mpsc::channel();
        let (mp_rel_tx, mp_rel_rx) = std::sync::mpsc::channel();
        let mp_inner = Arc::new(MemExt::default());
        let mp_ext = Arc::new(GatedPurgeExt {
            inner: Arc::clone(&mp_inner),
            entered: Mutex::new(Some(mp_enter_tx)),
            release: Mutex::new(Some(mp_rel_rx)),
        });
        let mp_coord = Arc::new(ExternalStorageCoordinator::new());
        let mp_cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "midpurge".into(),
                memory_max_bytes: 256 * 1024,
                disk_dir: Some(mid_dir.clone()),
                disk_max_bytes: 1_048_576,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("mp")
            .with_external_storage_coordinated(
                Arc::clone(&mp_ext) as Arc<dyn CacheStorage>,
                Arc::clone(&mp_coord),
            ),
        );
        mp_cache.register_as_active_external();
        let mpe = mp_cache.purge_epoch.load(Ordering::Acquire);
        let mp_ext_e = mp_coord.current_epoch();
        mp_cache
            .put_async_fenced(
                pk_a.into(),
                sk.clone(),
                make_entry_for(pk_a, b"mp-A"),
                mpe,
                mp_ext_e,
            )
            .await;
        mp_cache
            .put_async_fenced(
                pk_b.into(),
                sk.clone(),
                make_entry_for(pk_b, b"mp-B"),
                mpe,
                mp_ext_e,
            )
            .await;
        let mp_stem_b = mp_cache.l2_file_stem(&hash_l2_key(pk_b, &sk));
        let mp_path_b = mid_dir.join(format!("{mp_stem_b}.cache"));
        assert!(mp_path_b.exists());

        let mp_p = Arc::clone(&mp_cache);
        let mp_purge_task =
            tokio::task::spawn_blocking(move || mp_p.purge_entries(&PurgeMode::Exact, pk_a));
        mp_enter_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("purge entered ext.purge");
        assert!(mp_coord.lock.try_lock().is_err());
        let read_done = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let mp_r = Arc::clone(&mp_cache);
        let sk_r = sk.clone();
        let read_done_task = Arc::clone(&read_done);
        let mp_read_task = tokio::task::spawn_blocking(move || {
            let hit = mp_r.get(pk_b, &sk_r);
            read_done_task.store(true, Ordering::Release);
            hit
        });
        let mp_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while mp_coord.waiters.load(Ordering::Acquire) == 0 {
            assert!(
                std::time::Instant::now() < mp_deadline,
                "timed out waiting for read B to contend on coord.lock"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            !read_done.load(Ordering::Acquire),
            "read B observing mid-purge epoch must wait on coord.lock rather than wiping L2"
        );
        let _ = mp_rel_tx.send(());
        assert_eq!(mp_purge_task.await.expect("mp purge"), 1);
        let b_hit = mp_read_task
            .await
            .expect("mp read")
            .expect("B must remain readable during purge of A");
        assert_eq!(b_hit.body, b"mp-B");
        assert!(
            mp_cache
                .state
                .lock()
                .expect("lock")
                .buckets
                .contains_key(pk_b),
            "B must remain in L1 during purge of A"
        );
        assert!(
            mp_path_b.exists(),
            "B must remain on disk during purge of A"
        );
        let _ = std::fs::remove_dir_all(&mid_dir);

        // 3. Cross-generation shared L2 disk + external storage:
        //    - atomic `retire_disk(Some(&d_gen2))` transfers L2 & registers active under `coord.lock`
        //    - Gen 1 purging A immediately unlinks A from disk BEFORE any Gen 2 read (restart MISS)
        //    - unrelated key B stays intact on disk and in Gen 2
        //    - an L2 write ticket issued BEFORE Gen 1's purge is directly rejected by `write_l2_entry`
        //    - a blocked disk unlink returns 0 (never masked by ext) and persists a tombstone so
        //      cold restart still returns MISS!
        let tmp_dir = std::env::temp_dir().join(format!(
            "gateaegis-xgen-l2-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let disk_coord = Arc::new(ExternalStorageCoordinator::new());
        let disk_ext = Arc::new(MemExt::default());
        let disk_spec = || HierarchicalCacheSpec {
            id: "disk-xgen".into(),
            memory_max_bytes: 256 * 1024,
            disk_dir: Some(tmp_dir.clone()),
            disk_max_bytes: 1_048_576,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let d_gen1 = Arc::new(
            HierarchicalCache::new_for_reload(disk_spec(), false)
                .expect("d1")
                .with_external_storage_coordinated(
                    Arc::clone(&disk_ext) as Arc<dyn CacheStorage>,
                    Arc::clone(&disk_coord),
                ),
        );
        d_gen1.register_as_active_external();
        let d_gen2 = Arc::new(
            HierarchicalCache::new_for_reload(disk_spec(), true)
                .expect("d2")
                .with_external_storage_coordinated(
                    Arc::clone(&disk_ext) as Arc<dyn CacheStorage>,
                    Arc::clone(&disk_coord),
                ),
        );
        // Atomically transfers L2 ownership AND registers `d_gen2` under the same `coord.lock`.
        d_gen1.retire_disk(Some(&d_gen2));

        let de1 = d_gen2.purge_epoch.load(Ordering::Acquire);
        let dext = disk_coord.current_epoch();
        d_gen2
            .put_async_fenced(
                pk_a.into(),
                sk.clone(),
                make_entry_for(pk_a, b"disk-A"),
                de1,
                dext,
            )
            .await;
        d_gen2
            .put_async_fenced(
                pk_b.into(),
                sk.clone(),
                make_entry_for(pk_b, b"disk-B"),
                de1,
                dext,
            )
            .await;
        // Issue a pre-purge L2 write ticket for `pk` BEFORE `d_gen1` purges!
        let pre_purge_ticket = d_gen2
            .store_l1_fenced(pk, &sk, &make_entry(b"pre-purge-ticket"), de1, Some(dext))
            .expect("pre-purge L2 ticket");

        // Clear Gen 2's L1 so `pk_a` & `pk_b` reside on L2 disk + external storage.
        {
            let mut g = d_gen2.state.lock().expect("lock");
            g.buckets.clear();
            g.live_entries = 0;
            g.current_bytes = 0;
        }
        let stem_a = d_gen2.l2_file_stem(&hash_l2_key(pk_a, &sk));
        let stem_b = d_gen2.l2_file_stem(&hash_l2_key(pk_b, &sk));
        let path_a = tmp_dir.join(format!("{stem_a}.cache"));
        let path_b = tmp_dir.join(format!("{stem_b}.cache"));
        assert!(path_a.exists() && path_b.exists());

        // Gen 1 purges `pk_a`: BEFORE ANY READ ON `d_gen2`, `path_a` MUST ALREADY BE GONE while
        // unrelated `path_b` MUST STILL EXIST on disk, AND cold restart MUST MISS `pk_a` & HIT `pk_b`!
        assert!(d_gen1.purge_entries(&PurgeMode::Exact, pk_a) >= 1);
        assert!(
            !path_a.exists(),
            "old-gen purge must unlink active-gen L2 disk file immediately before any read"
        );
        assert!(
            path_b.exists(),
            "purging A must not wipe unrelated key B from disk"
        );
        let d_restart_immediate = HierarchicalCache::new(disk_spec()).expect("immediate restart");
        assert!(
            d_restart_immediate.get(pk_a, &sk).is_none(),
            "cold restart immediately after old-gen purge must MISS A"
        );
        assert_eq!(
            d_restart_immediate
                .get(pk_b, &sk)
                .expect("unrelated B survives restart")
                .body,
            b"disk-B"
        );
        drop(d_restart_immediate);

        // Directly run the pre-purge L2 write ticket AFTER purge -> MUST be rejected!
        d_gen2.write_l2_entry(
            &make_entry(b"pre-purge-ticket"),
            de1,
            Some(dext),
            pre_purge_ticket,
        );
        let stem_pk = d_gen2.l2_file_stem(&hash_l2_key(pk, &sk));
        assert!(
            !tmp_dir.join(format!("{stem_pk}.cache")).exists(),
            "pre-purge L2 write ticket must be rejected on publish after cross-gen purge"
        );
        assert!(
            d_gen2
                .lookup_matching_variant_async("origin", pk_a, &HeaderMap::new())
                .await
                .is_none()
        );
        assert_eq!(
            d_gen2
                .get(pk_b, &sk)
                .expect("B still readable on gen2")
                .body,
            b"disk-B"
        );

        // Simulate failed disk unlink on `pk_b` (directory occupying `.cache` path):
        // 1. Purge count must be 0 (external count 1 must NOT mask local unlink failure).
        // 2. Cold restart while `.cache` is STILL blocked keeps it hidden, tracked, and keeps `.purged`.
        // 3. Failed replacement `write_l2_entry` (rename fails while `.cache` is blocked) MUST keep
        //    `.purged` intact so restarting after restoring old `.cache` still returns MISS!
        // 4. After unblocking and succeeding with a fresh `put`, `.purged` is removed and cold
        //    restart returns HIT for the new value!
        let saved_b = tmp_dir.join("saved-b");
        std::fs::rename(&path_b, &saved_b).expect("save b");
        std::fs::create_dir(&path_b).expect("block unlink b");
        assert_eq!(
            d_gen2.purge_entries(&PurgeMode::Exact, pk_b),
            0,
            "external purge count must not mask a failed local L2 disk unlink"
        );
        let tombstone_b = tmp_dir.join(format!("{stem_b}.purged"));
        assert!(tombstone_b.exists(), "failed unlink must persist tombstone");

        // Cold restart while removal is STILL failing keeps entry hidden & tracked in failed_unlinks.
        let d_restart_still_blocked =
            HierarchicalCache::new(disk_spec()).expect("restart while still blocked");
        assert!(d_restart_still_blocked.get(pk_b, &sk).is_none());
        assert!(
            !d_restart_still_blocked
                .state
                .lock()
                .expect("lock")
                .l2_index
                .failed_unlinks
                .is_empty(),
            "startup must keep un-removable tombstoned file tracked in failed_unlinks"
        );
        assert!(tombstone_b.exists());

        // Attempt replacement write while `path_b` is STILL blocked (rename fails): tombstone MUST
        // remain on disk so restoring old `path_b` and restarting STILL returns MISS!
        let ep_rep = d_gen2.purge_epoch.load(Ordering::Acquire);
        let ext_rep = disk_coord.current_epoch();
        let blocked_ticket = d_gen2
            .store_l1_fenced(
                pk_b,
                &sk,
                &make_entry_for(pk_b, b"new-B"),
                ep_rep,
                Some(ext_rep),
            )
            .expect("ticket");
        d_gen2.write_l2_entry(
            &make_entry_for(pk_b, b"new-B"),
            ep_rep,
            Some(ext_rep),
            blocked_ticket,
        );
        assert!(
            tombstone_b.exists(),
            "failed rename must NOT delete prior tombstone"
        );
        std::fs::remove_dir(&path_b).expect("unblock b");
        std::fs::rename(&saved_b, &path_b).expect("restore old b");
        let d_restart_tombstone = HierarchicalCache::new(disk_spec()).expect("restart tombstone");
        assert!(
            d_restart_tombstone.get(pk_b, &sk).is_none(),
            "persisted tombstone after failed replacement must guarantee MISS on cold restart"
        );
        assert!(!path_b.exists() && !tombstone_b.exists());
        drop(d_restart_tombstone);

        // Keep `d_restart_still_blocked` (which recorded the unreadable blocked stem under a
        // placeholder `failed_unlinks` key at startup): now that `path_b` is unblocked, replacing
        // the same stem MUST adopt the placeholder as `old_key`, clear `failed_unlinks`, account
        // ONLY for the new file's bytes (no double-counting), and HIT the new value after restart!
        // Restore the marker cleared by startup so this write must remove it.
        std::fs::write(&tombstone_b, b"").expect("restore tombstone before replacement");
        assert!(tombstone_b.is_file());
        d_restart_still_blocked.put(pk_b, &sk, make_entry_for(pk_b, b"fresh-B"));
        assert!(
            !tombstone_b
                .try_exists()
                .expect("check tombstone after replacement"),
            "successful replacement must remove the tombstone"
        );
        let expected_new_bytes = std::fs::metadata(&path_b).expect("new b meta").len();
        {
            let guard = d_restart_still_blocked.state.lock().expect("lock");
            assert_eq!(
                guard.l2_index.entries.len(),
                1,
                "placeholder failed_unlinks record must be replaced, leaving exactly 1 L2 entry"
            );
            assert!(
                guard.l2_index.failed_unlinks.is_empty(),
                "replacing previously blocked stem must clear failed_unlinks"
            );
            assert_eq!(
                guard.l2_bytes, expected_new_bytes,
                "l2_bytes must equal exactly the new file size without double-counting"
            );
        }
        let d_restart_fresh = HierarchicalCache::new(disk_spec()).expect("restart fresh");
        assert_eq!(
            d_restart_fresh
                .get(pk_b, &sk)
                .expect("fresh replacement must HIT after restart")
                .body,
            b"fresh-B"
        );
        drop(d_restart_fresh);
        drop(d_restart_still_blocked);
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // 3b. Local-only (no external cache) purge with 2 disk entries where 1 fails unlink MUST
        //     return 1 (not 0 from double subtraction!).
        let local_dir = std::env::temp_dir().join(format!(
            "gateaegis-local-partial-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&local_dir);
        let local_cache = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "local-partial".into(),
            memory_max_bytes: 256 * 1024,
            disk_dir: Some(local_dir.clone()),
            disk_max_bytes: 1_048_576,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("local");
        local_cache.put(pk_a, &sk, make_entry_for(pk_a, b"LA"));
        local_cache.put(pk_b, &sk, make_entry_for(pk_b, b"LB"));
        let l_stem_a = local_cache.l2_file_stem(&hash_l2_key(pk_a, &sk));
        let l_path_a = local_dir.join(format!("{l_stem_a}.cache"));
        std::fs::remove_file(&l_path_a).expect("rm a");
        std::fs::create_dir(&l_path_a).expect("block a");
        assert_eq!(
            local_cache.purge_entries(&PurgeMode::Prefix, "ext.test/key-"),
            1,
            "2 local entries with 1 failed unlink must report 1 succeeded purge (no double subtraction)"
        );
        let _ = std::fs::remove_dir_all(&local_dir);

        // 4. HEAD tee_or_bypass must skip caching when response carries non-zero grpc-status
        //    trailer (synchronized via `OwnedCoalesceGuard` channel drop instead of fixed sleep).
        let (pipe_tx, pipe_body) = ResponsePipe::channel();
        let mut head_resp = Response::new(pipe_body);
        head_resp.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60"),
        );
        let (_stop_tx, stop_rx) = watch::channel(false);
        let (coal_tx, mut coal_rx) = watch::channel(CoalesceOutcome::InFlight);
        let coal_guard = OwnedCoalesceGuard {
            cache: Arc::clone(&cache),
            key: "head-grpc-trailer-key".into(),
            tx: Some(coal_tx),
        };
        let _ = cache.tee_or_bypass(
            "origin".into(),
            "http://ext.test/head-grpc-trailer".into(),
            &Method::HEAD,
            &HeaderMap::new(),
            false,
            &RouteCacheRules::default(),
            head_resp,
            Some(coal_guard),
            unix_now_secs(),
            cache.purge_epoch.load(Ordering::Acquire),
            coord.current_epoch(),
            stop_rx,
        );
        let slot1 = pipe_tx.reserve().await.expect("slot1");
        slot1.send(Ok(http_body::Frame::data(Bytes::from_static(b"payload"))));
        let mut trailers = HeaderMap::new();
        trailers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("13"),
        );
        let slot2 = pipe_tx.reserve().await.expect("slot2");
        slot2.send(Ok(http_body::Frame::trailers(trailers)));
        drop(pipe_tx);
        // Wait deterministically for the background HEAD tee task to finish and drop its guard.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), coal_rx.changed())
            .await
            .expect("head tee finished");
        assert!(
            cache
                .get("http://ext.test/head-grpc-trailer", &sk)
                .is_none(),
            "HEAD tee_or_bypass must not cache response with non-zero grpc-status trailer"
        );
    }
}
