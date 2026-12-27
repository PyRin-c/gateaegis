//! RFC 9111 hierarchical L1 (in-memory) + L2 (disk) HTTP cache with non-shared-safe Collapsed
//! Forwarding, Streaming Tee, finite `Vary`/`Accept-Encoding` normalization, conditional
//! revalidation (`304` merge), `stale-while-revalidate`/`stale-if-error` (RFC 5861), `Range`
//! (`206`) + strong-ETag `If-Range`, binary-framed Pure-Rust AEAD L2 encryption at rest, and
//! exact/prefix/tag Purge.

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use gateaegis_tls::fill_os_random;
use http::header::{
    ACCEPT_ENCODING, AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, DATE, ETAG,
    HeaderName, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE,
    LAST_MODIFIED, LOCATION, RANGE, SET_COOKIE, VARY,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CoalesceOutcome {
    InFlight,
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
    fn insert(&mut self, stem: impl AsRef<str>, entry: L2IndexEntry) {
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
}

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
    /// Secondary key index for external [`CacheStorage`] backends (`primary_key -> Vec<secondary_key>`).
    external_variants: HashMap<String, Vec<String>>,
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
    /// Optional library-injected [`CacheStorage`] backend (e.g. Redis / distributed cache).
    external_storage: Option<Arc<dyn CacheStorage>>,
    // Commit lock before state. Only publish/unlink and invalidation take
    // this lock. Reads and L1 hits never wait on filesystem work under state.
    disk_commit: Mutex<()>,
    state: Mutex<L1Inner>,
    inflight: Mutex<HashMap<String, watch::Receiver<CoalesceOutcome>>>,
    swr_inflight: Mutex<HashSet<String>>,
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
            for entry in read_dir.flatten() {
                let path = entry.path();
                let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if fname.starts_with(".tmp-") {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                if let Some(stem) = fname.strip_suffix(".cache") {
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
            }),
            inflight: Mutex::new(HashMap::new()),
            swr_inflight: Mutex::new(HashSet::new()),
            seq: AtomicU64::new(init_seq),
            purge_epoch: AtomicU64::new(1),
        })
    }

    /// Attaches a custom [`CacheStorage`] backend (injected via
    /// [`crate::ServerBuilder::with_cache_storage`]) consulted on L1 misses and mirrored on puts
    /// and purges.
    #[must_use]
    pub fn with_external_storage(mut self, storage: Arc<dyn CacheStorage>) -> Self {
        self.external_storage = Some(storage);
        self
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
                let _ = self.purge_entries(&PurgeMode::Exact, &primary_key);
                // Also invalidate same-origin relative `Location` / `Content-Location` targets.
                for hdr_name in [LOCATION, http::header::CONTENT_LOCATION] {
                    if let Some(val) = resp.headers().get(&hdr_name).and_then(|v| v.to_str().ok())
                        && val.starts_with('/')
                    {
                        let target_key = format!("{scheme}://{authority}{val}");
                        let _ = self.purge_entries(&PurgeMode::Exact, &target_key);
                    }
                }
            }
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
        if req_cc.no_store || (bypass_lookup && disable_store) {
            let mut resp = fetch_upstream(req).await;
            insert_x_cache(&mut resp, "BYPASS");
            return resp;
        }

        let has_authorization = req.headers().contains_key(AUTHORIZATION)
            || req.extensions().get::<RouteAuthenticated>().is_some();
        let now_secs = unix_now_secs();
        let start_epoch = self.purge_epoch.load(Ordering::Acquire);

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
                        let bg_req = build_revalidation_request(
                            &uri_bg,
                            &hdrs_bg,
                            req.extensions().get::<ProxyHeaderOverrides>(),
                            &entry_bg,
                            normalize_accept_encoding(req.headers()),
                        );
                        let req_started = now_secs;
                        let bg_epoch = start_epoch;
                        let bg_shutdown = shutdown.clone();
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
                                    bg_shutdown,
                                )
                                .await;
                        });
                    }
                    return serve_cached_entry(&entry, &method, req.headers(), now_secs, "STALE");
                }
                FreshnessState::StaleIfErrorOnly | FreshnessState::Expired => {
                    // Synchronous conditional revalidation (`If-None-Match` / `If-Modified-Since`).
                    let reval_req = build_revalidation_request(
                        req.uri(),
                        req.headers(),
                        req.extensions().get::<ProxyHeaderOverrides>(),
                        &entry,
                        normalize_accept_encoding(req.headers()),
                    );
                    let reval_started = unix_now_secs();
                    let upstream_resp = fetch_upstream(reval_req).await;
                    let reval_received = unix_now_secs();
                    if upstream_resp.status() == StatusCode::NOT_MODIFIED {
                        if let Some(merged) = merge_304_entry(
                            &entry,
                            upstream_resp.headers(),
                            req.headers(),
                            has_authorization,
                            self.max_object_bytes,
                            rules,
                            reval_started,
                            reval_received,
                        ) {
                            let merged_arc = Arc::new(merged);
                            if !disable_store {
                                self.put_async_fenced(
                                    primary_key.clone(),
                                    merged_arc.secondary_key.clone(),
                                    Arc::clone(&merged_arc),
                                    start_epoch,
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
                    if upstream_resp.status().is_server_error()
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
                        let cur = *rx.borrow();
                        if cur != CoalesceOutcome::InFlight {
                            break cur;
                        }
                        if rx.changed().await.is_err() {
                            break CoalesceOutcome::Bypass;
                        }
                    };
                    if outcome == CoalesceOutcome::Committed {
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
        mut shutdown: watch::Receiver<bool>,
    ) -> Response<GateBody> {
        let resp_received_secs = unix_now_secs();
        let initial_age_secs = compute_initial_age_secs(
            upstream_resp.headers(),
            req_started_secs,
            resp_received_secs,
        );
        let Some(policy) = evaluate_response_cacheability(
            upstream_resp.status(),
            upstream_resp.headers(),
            has_authorization,
            self.max_object_bytes,
            rules,
        ) else {
            // Non-cacheable (`private`, `no-store`, `Set-Cookie`, `Vary: *`, etc.): immediately
            // notify any waiting Collapsed Forwarding followers to bypass and fetch independently!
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
                        .put_async_fenced(primary_key, secondary_key, entry, start_epoch)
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
                    .put_async_fenced(primary_key, secondary_key, entry, start_epoch)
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

    #[allow(clippy::too_many_arguments)]
    async fn process_revalidation_background(
        self: &Arc<Self>,
        upstream_id: &str,
        primary_key: &str,
        old_entry: &CachedEntry,
        req_headers: &HeaderMap,
        rules: &RouteCacheRules,
        resp: Response<GateBody>,
        req_started_secs: u64,
        start_epoch: u64,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let now_secs = unix_now_secs();
        let has_auth = req_headers.contains_key(AUTHORIZATION);
        if resp.status() == StatusCode::NOT_MODIFIED {
            if let Some(merged) = merge_304_entry(
                old_entry,
                resp.headers(),
                req_headers,
                has_auth,
                self.max_object_bytes,
                rules,
                req_started_secs,
                now_secs,
            ) {
                let merged_arc = Arc::new(merged);
                self.put_async_fenced(
                    primary_key.to_string(),
                    merged_arc.secondary_key.clone(),
                    merged_arc,
                    start_epoch,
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
        ) else {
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
        self.put_async_fenced(primary_key.to_string(), secondary_key, entry, start_epoch)
            .await;
    }

    async fn lookup_matching_variant_async(
        self: &Arc<Self>,
        upstream_id: &str,
        primary_key: &str,
        req_headers: &HeaderMap,
    ) -> Option<Arc<CachedEntry>> {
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
                    .cloned()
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
        if let Some(ext) = &self.external_storage {
            let default_sk = build_secondary_key(upstream_id, &[], req_headers);
            let mut to_check = ext_secondary_keys;
            if !to_check.iter().any(|s| s == &default_sk) {
                to_check.insert(0, default_sk);
            }
            for sk in to_check {
                if let Some(entry) = ext.get(primary_key, &sk)
                    && entry.primary_key == primary_key
                    && entry.upstream_id == upstream_id
                    && secondary_matches(&entry, req_headers)
                {
                    if let Ok(mut guard) = self.state.lock() {
                        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                        self.put_l1_only(
                            &mut guard,
                            primary_key,
                            &entry.secondary_key,
                            Arc::clone(&entry),
                            seq,
                        );
                    }
                    return Some(entry);
                }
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
                return self.promote(key, Arc::new(entry));
            }
        }
        None
    }

    fn promote(&self, key: DiskKey, entry: Arc<CachedEntry>) -> Option<Arc<CachedEntry>> {
        let mut state = self.state.lock().ok()?;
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

    fn store_l1(
        &self,
        primary_key: &str,
        secondary_key: &str,
        entry: &Arc<CachedEntry>,
        expected_epoch: u64,
    ) -> Option<(Arc<str>, u64)> {
        let stem = self
            .disk_dir
            .as_ref()
            .filter(|_| self.disk_max_bytes != 0)
            .map(|_| Arc::<str>::from(self.l2_file_stem(&hash_l2_key(primary_key, secondary_key))));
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

    async fn put_async_fenced(
        self: &Arc<Self>,
        primary_key: String,
        secondary_key: String,
        entry: Arc<CachedEntry>,
        expected_epoch: u64,
    ) {
        if let Some(ext) = &self.external_storage
            && self.purge_epoch.load(Ordering::Acquire) == expected_epoch
        {
            ext.put(&primary_key, &secondary_key, Arc::clone(&entry));
            if let Ok(mut guard) = self.state.lock() {
                let list = guard
                    .external_variants
                    .entry(primary_key.clone())
                    .or_default();
                if !list.iter().any(|s| s == &secondary_key) {
                    if list.len() >= self.max_vary_variants {
                        list.remove(0);
                    }
                    list.push(secondary_key.clone());
                }
            }
        }
        let Some(ticket) = self.store_l1(&primary_key, &secondary_key, &entry, expected_epoch)
        else {
            return;
        };
        let cache = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || {
            cache.write_l2_entry(&entry, expected_epoch, ticket);
        })
        .await;
    }

    // Called only after a replacement snapshot has passed every fallible
    // validation. Draining requests can still use their original L1.
    pub(crate) fn retire_disk(&self, replacement: Option<&Self>) {
        let Some(dir) = &self.disk_dir else { return };
        let Ok(_commit) = self.disk_commit.lock() else {
            return;
        };
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.disk_retired = true;
        state.pending.clear();
        let mut bytes = std::mem::take(&mut state.l2_bytes);
        let mut index = std::mem::take(&mut state.l2_index);
        drop(state);

        // A changed configuration starts cold. Still transfer ownership of
        // old files for purge and accounting, or a later restart could bring
        // back content purged after this reload. No copy of the tree.
        let Some(next) = replacement.filter(|n| n.disk_dir.as_ref() == Some(dir)) else {
            return;
        };
        let first = self.seq.load(Ordering::Relaxed);
        if bytes > next.disk_max_bytes {
            index.entries.retain(|key, item| {
                if bytes <= next.disk_max_bytes {
                    return true;
                }
                let path = dir.join(format!("{}.cache", item.names.stem()));
                if let Err(e) = std::fs::remove_file(path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    index.failed_unlinks.insert(*key);
                    tracing::warn!(cache=%self.id,error=%e,"L2 eviction on reload failed, retry before restart");
                    return true;
                }
                index.failed_unlinks.remove(key);
                bytes -= item.file_bytes;
                false
            });
        }
        if let Ok(mut state) = next.state.lock() {
            state.l2_index = index;
            state.l2_bytes = bytes;
            state.first_readable_seq = first;
            next.seq.store(first, Ordering::Relaxed);
        }
    }

    fn evict_variant(&self, primary_key: &str, secondary_key: &str) {
        let Ok(_commit) = self.disk_commit.lock() else {
            return;
        };
        let stem = self
            .disk_dir
            .as_ref()
            .map(|_| self.l2_file_stem(&hash_l2_key(primary_key, secondary_key)));
        let removed = {
            let Ok(mut guard) = self.state.lock() else {
                return;
            };
            self.purge_epoch.fetch_add(1, Ordering::AcqRel);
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
            stem.and_then(|stem| guard.l2_index.find(primary_key, &stem))
                .and_then(|key| guard.remove_disk(key))
        };
        if let (Some((key, item)), Some(dir)) = (removed, &self.disk_dir) {
            self.unlink_disk(dir, key, item);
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
    // An unsuccessful removal must stay hidden, charged and purgeable.
    fn unlink_disk(&self, dir: &Path, key: DiskKey, item: DiskRecord) -> bool {
        if let Err(err) = std::fs::remove_file(dir.join(format!("{}.cache", item.names.stem())))
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(cache=%self.id,error=%err,"L2 unlink failed, retry before restart");
            if let Ok(mut guard) = self.state.lock() {
                guard.l2_bytes += item.file_bytes;
                guard.l2_index.failed_unlinks.insert(key);
                guard.l2_index.entries.insert(key, item);
            }
            return false;
        }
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
        (stem, seq): (Arc<str>, u64),
    ) {
        static TEMP_ID: AtomicU64 = AtomicU64::new(0);
        let Some(dir) = &self.disk_dir else { return };
        let temp_id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".tmp-{stem}-{}-{temp_id}", std::process::id()));
        let final_path = dir.join(format!("{stem}.cache"));
        let file_bytes = (self.purge_epoch.load(Ordering::Acquire) == expected_epoch)
            .then(|| self.encode_l2(entry, &stem))
            .flatten()
            .and_then(|buf| {
                std::fs::write(&tmp_path, &buf)
                    .ok()
                    .map(|()| buf.len() as u64)
            });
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
            guard.l2_index.find(&entry.primary_key, &stem)
        };
        let published = file_bytes.filter(|size| {
            self.purge_epoch.load(Ordering::Acquire) == expected_epoch
                && self.make_disk_room(dir, old_key, *size)
                && std::fs::rename(&tmp_path, &final_path).is_ok()
        });
        if let Ok(mut guard) = self.state.lock() {
            if guard.pending.get(&stem) == Some(&seq) {
                guard.pending.remove(&stem);
            }
            let old = old_key.and_then(|key| guard.remove_disk(key));
            let Some(file_bytes) = published else {
                drop(guard);
                let _ = std::fs::remove_file(&tmp_path);
                if let Some((key, item)) = old {
                    self.unlink_disk(dir, key, item);
                }
                return;
            };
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
        }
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
        self.promote(key, Arc::new(entry))
    }

    fn put(&self, primary_key: &str, secondary_key: &str, entry: Arc<CachedEntry>) {
        let epoch = self.purge_epoch.load(Ordering::Acquire);
        if let Some(ticket) = self.store_l1(primary_key, secondary_key, &entry, epoch) {
            self.write_l2_entry(&entry, epoch, ticket);
        }
    }

    fn purge(&self, mode: &PurgeMode, target: &str) -> usize {
        let Ok(_commit) = self.disk_commit.lock() else {
            return 0;
        };
        let mut to_unlink = Vec::new();
        let mut purged = 0usize;
        {
            let Ok(mut guard) = self.state.lock() else {
                return 0;
            };
            self.purge_epoch.fetch_add(1, Ordering::AcqRel);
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
                    purged += 1;
                    if has_disk {
                        purged_stems.insert(self.l2_file_stem(&hash_l2_key(pk, sk)));
                    }
                    false
                });
                !variants.is_empty()
            });
            if purged != 0 {
                guard.current_bytes -= freed;
                guard.live_entries -= purged;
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
                    purged += 1;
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
        }
        if let Some(dir) = &self.disk_dir {
            for (key, item) in to_unlink {
                if !self.unlink_disk(dir, key, item) {
                    purged = purged.saturating_sub(1);
                }
            }
        }
        if let Some(ext) = &self.external_storage {
            purged = purged.max(ext.purge(mode, target));
            if let Ok(mut guard) = self.state.lock() {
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
                        guard.external_variants.clear();
                    }
                }
            }
        }
        purged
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
fn split_cc_outside_quotes(input: &str) -> impl Iterator<Item = &str> {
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
    // Never cache responses carrying `Set-Cookie` (RFC 9111 safety).
    if headers.contains_key(SET_COOKIE) {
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
        assert!(cache.promote(key, Arc::clone(&v1)).is_none());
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
        cache.write_l2_entry(&v1, epoch, delayed);
        assert!(cache.get(pk, sk).is_none());
        let pending = cache.store_l1(pk, sk, &v1, epoch).expect("pending");
        assert_eq!(cache.purge_entries(&PurgeMode::Prefix, "site/"), 1);
        cache.write_l2_entry(&v1, epoch, pending);
        assert!(cache.store_l1(pk, sk, &v1, epoch).is_none());
        assert_eq!(cache.usage_bytes(), (0, 0));
        assert_eq!(std::fs::read_dir(&dir).expect("empty").count(), 0);
        let new_epoch = cache.purge_epoch.load(Ordering::Acquire);
        let pending = cache.store_l1(pk, sk, &v1, new_epoch).expect("drain");
        let next = HierarchicalCache::new_for_reload(spec.clone(), true).expect("reload");
        cache.put(&other.primary_key, sk, Arc::clone(&other));
        cache.retire_disk(Some(&next));
        assert!(next.get(&other.primary_key, sk).is_none());
        assert_eq!(next.purge_entries(&PurgeMode::Exact, &other.primary_key), 1);
        next.put(pk, sk, Arc::clone(&v2));
        cache.write_l2_entry(&v1, new_epoch, pending);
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
            assert_eq!(*follower.borrow(), CoalesceOutcome::Bypass);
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
}
