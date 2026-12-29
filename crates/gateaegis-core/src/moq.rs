//! 100% Pure Safe Rust Media over QUIC (`MoQ` / `moq-00`) Pub-Sub GOP Object Relay.
//!
//! Runs natively alongside HTTP/3 on GateAegis's Pure-Rust `quinn` + `quantaegis-rustls` QUIC
//! listeners (zero `unsafe`, zero native C crypto).
//!
//! > Note: Wire framing on ALPN `moq-00` uses GateAegis's lightweight binary Pub-Sub framing
//! > documented on [`handle_moq_quic_connection`] (not full IETF `moq-transport` draft wire
//! > compatibility).
//!
//! # Security & Resource Invariants
//! - **Fail-closed authorization (H12)**: QUIC client publish and subscribe permissions are
//!   evaluated independently against explicit listener namespace allowlists (default deny) and
//!   optional mTLS requirement. Track keys are strictly scoped by `(listener_id, namespace, track)`
//!   so listeners and slash-containing names can never collide.
//! - **Effective memory & object caps (H13)**: Enforces `max_tracks` on both publish AND subscribe,
//!   auto-reclaims idle empty tracks on drop/eviction, rejects empty payloads, bounds per-track and
//!   global object counts + overhead-adjusted bytes, streams inbound frames in bounded 64 KiB
//!   chunks under a global read-buffer budget, and enforces per-connection stream caps + read
//!   timeouts.
//! - **Clean teardown & monotonic skip (H14)**: All stream handlers run inside a connection-owned
//!   `JoinSet` racing `conn.closed()`, `send.stopped()`, and shutdown/reload signals. Stale-group
//!   skipping strictly advances forward (`seq >= next_seq`) to a keyframe (`object_id == 0`) so
//!   out-of-order late frames can never cause re-delivery loops.
//! - **Datagram demultiplexing (M5)**: Every subscription receives a connection-unique 4-byte
//!   `subscription_id` header on its stream, and every unreliable QUIC datagram is prefixed with
//!   that `subscription_id`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;

/// ALPN token registered alongside `h3` when `listeners[].quic.moq_alpn = true`.
pub const MOQ_ALPN_PROTOCOL: &[u8] = b"moq-00";

/// Estimated per-object heap/metadata overhead charged against `max_bytes_total` so tiny objects
/// cannot bypass global memory bounds (H13).
const OBJECT_OVERHEAD_BYTES: usize = 96;
/// Maximum single inbound wire object payload size (1 MiB).
const MAX_WIRE_OBJECT_BYTES: usize = 1024 * 1024;
/// Bounded incremental read chunk size (never allocate `plen` before bytes arrive, H13).
const WIRE_READ_CHUNK_BYTES: usize = 64 * 1024;
/// Per-object scratch buffer size charged against `read_budget` alongside `plen` (H13).
const WIRE_SCRATCH_BYTES: usize = 16 * 1024;
/// Maximum concurrent bidirectional streams accepted per `MoQ` QUIC connection.
const MAX_STREAMS_PER_CONN: usize = 64;
/// Global concurrent inbound read-buffer budget across all publisher streams (16 MiB).
const GLOBAL_READ_BUDGET_BYTES: usize = 16 * 1024 * 1024;
/// Per-frame / per-object total read deadline on a `MoQ` stream (H13).
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-object write deadline on a `MoQ` subscriber stream so stalled readers never pin in-flight
/// payload buffers indefinitely (M16).
const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle TTL after which dormant tracks with zero active publishers/subscribers are reclaimed (H13).
const IDLE_DORMANT_TRACK_TTL: Duration = Duration::from_secs(60);

static NEXT_RELAY_ID: AtomicU64 = AtomicU64::new(1);

/// Per-listener fail-closed authorization policy for native `MoQ` (`moq-00`) sessions (H12).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MoqAccessPolicy {
    /// Namespaces permitted for QUIC client publish (`0x02`); empty = deny all, `"*"` = any.
    pub publish_namespaces: Vec<String>,
    /// Namespaces permitted for QUIC client subscribe (`0x01`); empty = deny all, `"*"` = any.
    pub subscribe_namespaces: Vec<String>,
    /// Require verified mTLS peer certificate for QUIC client publish (`0x02`).
    pub require_mtls_for_publish: bool,
    /// Optional SPIFFE URI allowlist restricting which authenticated mTLS client identities may
    /// publish (when non-empty, automatically requires mTLS + exact SPIFFE URI match; H12).
    pub publish_spiffe_ids: Vec<String>,
}

impl MoqAccessPolicy {
    /// Returns `true` when `namespace` is permitted for client publish given `has_client_cert`
    /// and optional verified `peer_spiffe_id` (H12).
    pub fn can_publish(
        &self,
        namespace: &str,
        has_client_cert: bool,
        peer_spiffe_id: Option<&str>,
    ) -> bool {
        if !self.publish_spiffe_ids.is_empty() {
            if !has_client_cert {
                return false;
            }
            let spiffe_ok = peer_spiffe_id
                .is_some_and(|id| self.publish_spiffe_ids.iter().any(|allowed| allowed == id));
            if !spiffe_ok {
                return false;
            }
        } else if self.require_mtls_for_publish && !has_client_cert {
            return false;
        }
        namespace_allowed(&self.publish_namespaces, namespace)
    }

    /// Returns `true` when `namespace` is permitted for client subscribe.
    pub fn can_subscribe(&self, namespace: &str) -> bool {
        namespace_allowed(&self.subscribe_namespaces, namespace)
    }
}

fn namespace_allowed(allowlist: &[String], namespace: &str) -> bool {
    allowlist
        .iter()
        .any(|allowed| allowed == "*" || allowed == namespace)
}

/// Collision-free scoped track identifier separating listeners, namespaces, and track names (H12).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct MoqTrackKey {
    /// Owning listener identifier (e.g. `"moq_https"` or `"default"`).
    pub listener_id: String,
    /// Media namespace.
    pub namespace: String,
    /// Track name within `namespace`.
    pub track_name: String,
}

impl MoqTrackKey {
    /// Constructs a new collision-free [`MoqTrackKey`].
    pub fn new(listener_id: &str, namespace: &str, track_name: &str) -> Self {
        Self {
            listener_id: listener_id.to_string(),
            namespace: namespace.to_string(),
            track_name: track_name.to_string(),
        }
    }
}

/// Memory, object-count, and lag bounds for [`MoqRelay`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoqRelayConfig {
    /// Maximum recent GOP groups retained per track (default `8`).
    pub max_groups_per_track: usize,
    /// Maximum GOP lag tolerated before a slow subscriber skips stale groups to the newest GOP
    /// (default `2`).
    pub max_lag_groups: u64,
    /// Hard global buffered memory ceiling across all tracks including overhead (default `64 MiB`).
    pub max_bytes_total: usize,
    /// Maximum concurrent distinct tracks permitted across publish & subscribe (default `1024`).
    pub max_tracks: usize,
    /// Maximum buffered objects per track (default `1024`).
    pub max_objects_per_track: usize,
    /// Hard global buffered object count across all tracks (default `16_384`).
    pub max_objects_total: usize,
}

impl Default for MoqRelayConfig {
    fn default() -> Self {
        Self {
            max_groups_per_track: 8,
            max_lag_groups: 2,
            max_bytes_total: 64 * 1024 * 1024,
            max_tracks: 1_024,
            max_objects_per_track: 1_024,
            max_objects_total: 16_384,
        }
    }
}

/// Immutable, zero-copy `MoQ` media object (frame or chunk within a GOP group).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MoqObject {
    /// Monotonic GOP / keyframe group identifier.
    pub group_id: u64,
    /// Object sequence index within `group_id` (`0` = keyframe / init).
    pub object_id: u64,
    /// Priority (`0` = highest, `255` = lowest).
    pub priority: u8,
    /// Whether this object may be delivered over unreliable QUIC datagrams.
    pub datagram: bool,
    /// Zero-copy media payload bytes (must be non-empty).
    pub payload: Bytes,
}

struct TrackState {
    objects: VecDeque<(u64, MoqObject)>,
    next_seq: u64,
    latest_group_id: u64,
    /// Monotonically incremented each time a new publisher acquires this track so subscribers
    /// immediately resynchronize to the new publisher's GOP numbering (H14).
    publisher_gen: u64,
    bytes: usize,
    active_subscribers: usize,
    /// Exclusive active QUIC publisher stream ID preventing concurrent publisher hijacking/interleaving (H12).
    active_publisher: Option<u64>,
    last_activity: Instant,
    notify: Arc<Notify>,
}

impl TrackState {
    fn new(now: Instant) -> Self {
        Self {
            objects: VecDeque::new(),
            next_seq: 1,
            latest_group_id: 0,
            publisher_gen: 1,
            bytes: 0,
            active_subscribers: 0,
            active_publisher: None,
            last_activity: now,
            notify: Arc::new(Notify::new()),
        }
    }
}

struct RelayInner {
    tracks: HashMap<MoqTrackKey, TrackState>,
    total_bytes: usize,
    total_objects: usize,
}

impl RelayInner {
    /// Reclaims empty unowned tracks AND dormant tracks with zero active publishers/subscribers
    /// that have been idle longer than `ttl`, accurately decrementing global totals (H13).
    fn reap_idle_tracks(&mut self, now: Instant, ttl: Duration) {
        let mut freed_bytes = 0usize;
        let mut freed_objs = 0usize;
        self.tracks.retain(|_, t| {
            let idle_unowned = t.active_subscribers == 0 && t.active_publisher.is_none();
            let should_remove = idle_unowned
                && (t.objects.is_empty() || now.duration_since(t.last_activity) >= ttl);
            if should_remove {
                freed_bytes = freed_bytes.saturating_add(t.bytes);
                freed_objs = freed_objs.saturating_add(t.objects.len());
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed_bytes);
        self.total_objects = self.total_objects.saturating_sub(freed_objs);
    }
}

/// Thread-safe, memory-bounded Media over QUIC (`MoQ`) Pub-Sub Object/GOP relay.
pub struct MoqRelay {
    relay_id: u64,
    cfg: MoqRelayConfig,
    idle_track_ttl: Duration,
    inner: Mutex<RelayInner>,
    read_budget: Arc<Semaphore>,
    /// Bounds total payload bytes simultaneously held in-flight by subscriber QUIC writers (M16).
    inflight_send_budget: Arc<Semaphore>,
    next_publisher_id: AtomicU64,
}

/// RAII exclusive track-publisher ownership token preventing concurrent QUIC publishers from
/// hijacking or interleaving frames on the same `(listener_id, namespace, track_name)` (H12, M17).
pub struct MoqPublisherGuard {
    relay: Arc<MoqRelay>,
    relay_id: u64,
    key: MoqTrackKey,
    publisher_id: u64,
}

impl Drop for MoqPublisherGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.relay.inner.lock()
            && let Some(t) = g.tracks.get_mut(&self.key)
            && t.active_publisher == Some(self.publisher_id)
        {
            t.active_publisher = None;
            t.last_activity = Instant::now();
            if t.active_subscribers == 0 && t.objects.is_empty() {
                g.tracks.remove(&self.key);
            }
        }
    }
}

impl MoqRelay {
    /// Creates a new [`MoqRelay`] with strict memory, object-count, and GOP-lag bounds.
    pub fn new(cfg: MoqRelayConfig) -> Arc<Self> {
        Self::with_idle_track_ttl(cfg, IDLE_DORMANT_TRACK_TTL)
    }

    /// Creates a new [`MoqRelay`] with a custom dormant-track eviction TTL (H13).
    pub fn with_idle_track_ttl(cfg: MoqRelayConfig, idle_track_ttl: Duration) -> Arc<Self> {
        let send_cap = cfg.max_bytes_total.clamp(1, u32::MAX as usize);
        Arc::new(Self {
            relay_id: NEXT_RELAY_ID.fetch_add(1, Ordering::Relaxed),
            cfg,
            idle_track_ttl,
            inner: Mutex::new(RelayInner {
                tracks: HashMap::new(),
                total_bytes: 0,
                total_objects: 0,
            }),
            read_budget: Arc::new(Semaphore::new(GLOBAL_READ_BUDGET_BYTES)),
            inflight_send_budget: Arc::new(Semaphore::new(send_cap)),
            next_publisher_id: AtomicU64::new(1),
        })
    }

    /// Acquires exclusive publisher ownership for `(listener_id, namespace, track_name)`.
    ///
    /// On publisher handoff/reconnection onto an existing track, bumps `publisher_gen`, clears
    /// stale prior-publisher GOP history, and resets `latest_group_id` so a reconnected publisher
    /// restarting from `group_id = 0/1` is never discarded by subscribers (H12, H14).
    ///
    /// Returns `None` if another publisher already owns this track or if `max_tracks` is full (H12, H13).
    pub fn try_acquire_publisher(
        self: &Arc<Self>,
        listener_id: &str,
        namespace: &str,
        track_name: &str,
    ) -> Option<MoqPublisherGuard> {
        let key = MoqTrackKey::new(listener_id, namespace, track_name);
        let now = Instant::now();
        let pub_id = self.next_publisher_id.fetch_add(1, Ordering::Relaxed);
        let notify = {
            let mut g = self.inner.lock().ok()?;
            g.reap_idle_tracks(now, self.idle_track_ttl);
            let existed = g.tracks.contains_key(&key);
            if !existed && g.tracks.len() >= self.cfg.max_tracks {
                return None;
            }
            let (freed_bytes, freed_objs, notify) = {
                let track = g
                    .tracks
                    .entry(key.clone())
                    .or_insert_with(|| TrackState::new(now));
                if track.active_publisher.is_some() {
                    return None;
                }
                let mut fb = 0usize;
                let mut fo = 0usize;
                if existed {
                    // H14: Separate publisher generations cleanly on takeover/reconnect.
                    track.publisher_gen = track.publisher_gen.saturating_add(1);
                    track.latest_group_id = 0;
                    fb = track.bytes;
                    fo = track.objects.len();
                    track.objects.clear();
                    track.bytes = 0;
                }
                track.active_publisher = Some(pub_id);
                track.last_activity = now;
                (fb, fo, Arc::clone(&track.notify))
            };
            g.total_bytes = g.total_bytes.saturating_sub(freed_bytes);
            g.total_objects = g.total_objects.saturating_sub(freed_objs);
            notify
        };
        notify.notify_waiters();
        Some(MoqPublisherGuard {
            relay: Arc::clone(self),
            relay_id: self.relay_id,
            key,
            publisher_id: pub_id,
        })
    }

    /// Publishes an object on a track owned by `guard`, verifying BOTH relay membership and
    /// exclusive publisher identity (H12, M17).
    pub fn publish_with_guard(&self, guard: &MoqPublisherGuard, obj: MoqObject) -> bool {
        if guard.relay_id != self.relay_id {
            return false;
        }
        self.publish_inner(guard.key.clone(), Some(guard.publisher_id), obj)
    }

    /// Publishes an object onto `(namespace, track_name)` in the `"default"` listener scope.
    pub fn publish(&self, namespace: &str, track_name: &str, obj: MoqObject) -> bool {
        self.publish_for_listener("default", namespace, track_name, obj)
    }

    /// Publishes an object onto `(listener_id, namespace, track_name)` and wakes subscribers.
    ///
    /// Returns `false` if the payload is empty, an exclusive QUIC publisher owns the track,
    /// global bounds are exceeded, or `max_tracks` is full.
    pub fn publish_for_listener(
        &self,
        listener_id: &str,
        namespace: &str,
        track_name: &str,
        obj: MoqObject,
    ) -> bool {
        self.publish_inner(
            MoqTrackKey::new(listener_id, namespace, track_name),
            None,
            obj,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn publish_inner(
        &self,
        key: MoqTrackKey,
        expected_publisher: Option<u64>,
        obj: MoqObject,
    ) -> bool {
        if obj.payload.is_empty() {
            return false;
        }
        let charged = obj.payload.len().saturating_add(OBJECT_OVERHEAD_BYTES);
        if charged > self.cfg.max_bytes_total || self.cfg.max_objects_total == 0 {
            return false;
        }
        let now = Instant::now();
        let notify = {
            let Ok(mut g) = self.inner.lock() else {
                return false;
            };
            g.reap_idle_tracks(now, self.idle_track_ttl);
            if let Some(existing) = g.tracks.get(&key) {
                match (expected_publisher, existing.active_publisher) {
                    (Some(pid), Some(active)) if pid != active => return false,
                    (Some(_), None) | (None, Some(_)) => return false,
                    _ => {}
                }
                // M17: Reject late objects belonging to already-expired groups (< min_group) AND
                // reject duplicate or out-of-order `object_id` within the same buffered `group_id`
                // so stale/duplicate frames cannot linger inside the retention window.
                let cur_min_group = existing
                    .latest_group_id
                    .saturating_sub(self.cfg.max_groups_per_track.saturating_sub(1) as u64);
                if !existing.objects.is_empty() && obj.group_id < cur_min_group {
                    return false;
                }
                if existing
                    .objects
                    .iter()
                    .any(|(_, o)| o.group_id == obj.group_id && o.object_id == obj.object_id)
                {
                    return false;
                }
            } else {
                // M17: A guarded publish MUST target an already-registered track owned by that guard.
                if expected_publisher.is_some() || g.tracks.len() >= self.cfg.max_tracks {
                    return false;
                }
            }

            // Enforce global byte and object count caps by evicting oldest buffered objects.
            while g.total_bytes.saturating_add(charged) > self.cfg.max_bytes_total
                || g.total_objects.saturating_add(1) > self.cfg.max_objects_total
            {
                let Some(evict_key) = g
                    .tracks
                    .iter()
                    .find(|(_, t)| !t.objects.is_empty())
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                let evicted_info = g.tracks.get_mut(&evict_key).and_then(|t| {
                    t.objects.pop_front().map(|(_, old)| {
                        let old_charged = old.payload.len().saturating_add(OBJECT_OVERHEAD_BYTES);
                        t.bytes = t.bytes.saturating_sub(old_charged);
                        let remove_track = t.objects.is_empty()
                            && t.active_subscribers == 0
                            && t.active_publisher.is_none()
                            && evict_key != key;
                        (old_charged, remove_track)
                    })
                });
                if let Some((old_charged, remove_track)) = evicted_info {
                    g.total_bytes = g.total_bytes.saturating_sub(old_charged);
                    g.total_objects = g.total_objects.saturating_sub(1);
                    if remove_track {
                        g.tracks.remove(&evict_key);
                    }
                }
            }
            if g.total_bytes.saturating_add(charged) > self.cfg.max_bytes_total
                || g.total_objects.saturating_add(1) > self.cfg.max_objects_total
            {
                return false;
            }

            let track = g.tracks.entry(key).or_insert_with(|| TrackState::new(now));
            track.last_activity = now;
            let seq = track.next_seq;
            track.next_seq = track.next_seq.saturating_add(1);
            track.latest_group_id = track.latest_group_id.max(obj.group_id);
            track.bytes = track.bytes.saturating_add(charged);
            track.objects.push_back((seq, obj));

            let min_group = track
                .latest_group_id
                .saturating_sub(self.cfg.max_groups_per_track.saturating_sub(1) as u64);
            let mut evicted_bytes = 0usize;
            let mut evicted_objs = 0usize;
            // M17: Remove ALL objects older than `min_group` regardless of deque position (handles
            // late-arriving out-of-order old groups), then enforce `max_objects_per_track`.
            track.objects.retain(|(_, f)| {
                if f.group_id < min_group {
                    let old_charged = f.payload.len().saturating_add(OBJECT_OVERHEAD_BYTES);
                    evicted_bytes = evicted_bytes.saturating_add(old_charged);
                    evicted_objs = evicted_objs.saturating_add(1);
                    false
                } else {
                    true
                }
            });
            track.bytes = track.bytes.saturating_sub(evicted_bytes);
            while track.objects.len() > self.cfg.max_objects_per_track {
                if let Some((_, old)) = track.objects.pop_front() {
                    let old_charged = old.payload.len().saturating_add(OBJECT_OVERHEAD_BYTES);
                    track.bytes = track.bytes.saturating_sub(old_charged);
                    evicted_bytes = evicted_bytes.saturating_add(old_charged);
                    evicted_objs = evicted_objs.saturating_add(1);
                } else {
                    break;
                }
            }
            let notify = Arc::clone(&track.notify);
            g.total_bytes = g
                .total_bytes
                .saturating_add(charged)
                .saturating_sub(evicted_bytes);
            g.total_objects = g
                .total_objects
                .saturating_add(1)
                .saturating_sub(evicted_objs);
            notify
        };
        notify.notify_waiters();
        true
    }

    /// Subscribes to live objects on `(namespace, track_name)` in the `"default"` listener scope.
    pub fn subscribe(self: &Arc<Self>, namespace: &str, track_name: &str) -> MoqSubscription {
        self.try_subscribe_for_listener("default", namespace, track_name)
            .unwrap_or_else(|| MoqSubscription {
                relay: Arc::clone(self),
                key: MoqTrackKey::new("default", namespace, track_name),
                next_seq: 1,
                observed_publisher_gen: 1,
                last_delivered_group: None,
                last_delivered_object_id: None,
                awaiting_keyframe: true,
                dropped_stale_objects: 0,
                notify: Arc::new(Notify::new()),
                registered: false,
            })
    }

    /// Subscribes to live objects on `(listener_id, namespace, track_name)`, enforcing
    /// `max_tracks` on creation (H13). Returns `None` if the global track cap is saturated.
    pub fn try_subscribe_for_listener(
        self: &Arc<Self>,
        listener_id: &str,
        namespace: &str,
        track_name: &str,
    ) -> Option<MoqSubscription> {
        let key = MoqTrackKey::new(listener_id, namespace, track_name);
        let now = Instant::now();
        let (cursor, pub_gen, notify) = {
            let mut g = self.inner.lock().ok()?;
            g.reap_idle_tracks(now, self.idle_track_ttl);
            if !g.tracks.contains_key(&key) && g.tracks.len() >= self.cfg.max_tracks {
                return None;
            }
            let track = g
                .tracks
                .entry(key.clone())
                .or_insert_with(|| TrackState::new(now));
            track.active_subscribers = track.active_subscribers.saturating_add(1);
            track.last_activity = now;
            let latest_gid = track.latest_group_id;
            // H14: Start strictly at a keyframe (`object_id == 0`) in the latest GOP if one is
            // buffered, otherwise await the next arriving keyframe rather than delivering deltas!
            let start_seq = track
                .objects
                .iter()
                .find(|(_, o)| o.group_id == latest_gid && o.object_id == 0)
                .map_or(track.next_seq, |(s, _)| *s);
            (start_seq, track.publisher_gen, Arc::clone(&track.notify))
        };
        Some(MoqSubscription {
            relay: Arc::clone(self),
            key,
            next_seq: cursor,
            observed_publisher_gen: pub_gen,
            last_delivered_group: None,
            last_delivered_object_id: None,
            awaiting_keyframe: true,
            dropped_stale_objects: 0,
            notify,
            registered: true,
        })
    }

    /// Returns total buffered bytes (including metadata overhead) across all live `MoQ` tracks.
    pub fn total_buffered_bytes(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.total_bytes)
    }

    /// Returns the number of currently tracked live `MoQ` tracks.
    pub fn track_count(&self) -> usize {
        self.inner.lock().map_or(0, |g| g.tracks.len())
    }
}

/// Live subscriber handle yielding zero-copy [`MoqObject`]s with automatic forward-only
/// stale-group skipping, monotonic group delivery, keyframe resynchronization, and automatic
/// idle-track reclamation on drop.
pub struct MoqSubscription {
    relay: Arc<MoqRelay>,
    key: MoqTrackKey,
    next_seq: u64,
    observed_publisher_gen: u64,
    last_delivered_group: Option<u64>,
    last_delivered_object_id: Option<u64>,
    awaiting_keyframe: bool,
    dropped_stale_objects: u64,
    notify: Arc<Notify>,
    registered: bool,
}

impl Drop for MoqSubscription {
    fn drop(&mut self) {
        if !self.registered {
            return;
        }
        if let Ok(mut g) = self.relay.inner.lock()
            && let Some(t) = g.tracks.get_mut(&self.key)
        {
            t.active_subscribers = t.active_subscribers.saturating_sub(1);
            t.last_activity = Instant::now();
            if t.active_subscribers == 0 && t.active_publisher.is_none() && t.objects.is_empty() {
                g.tracks.remove(&self.key);
            }
        }
    }
}

impl MoqSubscription {
    /// Returns the cumulative count of stale objects skipped to keep live latency bounded.
    pub const fn dropped_stale_objects(&self) -> u64 {
        self.dropped_stale_objects
    }

    /// Forces the subscriber to resynchronize on the next strictly newer GOP keyframe
    /// (`object_id == 0`), e.g. after dropping a frame under outbound send-budget pressure (M16).
    pub(crate) fn force_resync_keyframe(&mut self) {
        self.awaiting_keyframe = true;
    }

    /// Awaits the next live [`MoqObject`], automatically skipping stale GOPs when lagging behind
    /// `MoqRelayConfig::max_lag_groups`.
    ///
    /// Strictly forward-only (`seq >= self.next_seq`) and monotonic in `group_id`:
    /// - Never regresses to an older `group_id` than already delivered, even within `max_lag_groups`.
    /// - After skipping stale frames, waits strictly for a real keyframe (`object_id == 0`) in a
    ///   fresh GOP instead of delivering an undecodable mid-GOP delta frame (H14).
    pub async fn recv(&mut self) -> Option<MoqObject> {
        if !self.registered {
            return None;
        }
        loop {
            let notified = self.notify.notified();
            if let Ok(g) = self.relay.inner.lock()
                && let Some(track) = g.tracks.get(&self.key)
            {
                // H14: If a new publisher generation took over the track, reset group tracking and
                // resynchronize cleanly on the new publisher's next keyframe (`object_id == 0`)!
                if track.publisher_gen != self.observed_publisher_gen {
                    self.observed_publisher_gen = track.publisher_gen;
                    self.last_delivered_group = None;
                    self.last_delivered_object_id = None;
                    self.awaiting_keyframe = true;
                }
                // H14: If objects ahead of `self.next_seq` were already evicted by buffer/byte/group
                // caps, treat the seq discontinuity as a drop and resynchronize on a keyframe!
                if let Some(&(front_seq, _)) = track.objects.front()
                    && front_seq > self.next_seq
                {
                    let evicted_gap = front_seq.saturating_sub(self.next_seq);
                    self.dropped_stale_objects =
                        self.dropped_stale_objects.saturating_add(evicted_gap);
                    self.next_seq = front_seq;
                    self.awaiting_keyframe = true;
                }

                let max_lag = self.relay.cfg.max_lag_groups;
                let min_fresh_group = track.latest_group_id.saturating_sub(max_lag);

                if let Some((seq, obj)) = track.objects.iter().find(|(s, _)| *s >= self.next_seq) {
                    if obj.group_id < min_fresh_group {
                        self.awaiting_keyframe = true;
                    }
                    if self.awaiting_keyframe {
                        // M17: Once a subscriber has delivered any object from group `lg` under
                        // the current `publisher_gen`, resynchronization MUST advance strictly to
                        // a NEWER group (`o.group_id > lg`, never `saturating_add(1)` which
                        // saturates at `u64::MAX`!).
                        if let Some((jump_seq, fresh_kf)) = track.objects.iter().find(|(s, o)| {
                            *s >= self.next_seq
                                && o.group_id >= min_fresh_group
                                && self.last_delivered_group.is_none_or(|lg| o.group_id > lg)
                                && o.object_id == 0
                        }) {
                            let skipped = track
                                .objects
                                .iter()
                                .filter(|(s, _)| *s >= self.next_seq && *s < *jump_seq)
                                .count() as u64;
                            self.dropped_stale_objects =
                                self.dropped_stale_objects.saturating_add(skipped);
                            self.next_seq = jump_seq.saturating_add(1);
                            self.last_delivered_group = Some(fresh_kf.group_id);
                            self.last_delivered_object_id = Some(fresh_kf.object_id);
                            self.awaiting_keyframe = false;
                            return Some(fresh_kf.clone());
                        }
                        // No fresh keyframe available yet: drop all currently buffered stale or
                        // mid-GOP delta objects monotonically and await the next keyframe (H14).
                        let skipped = track
                            .objects
                            .iter()
                            .filter(|(s, _)| *s >= self.next_seq)
                            .count() as u64;
                        self.dropped_stale_objects =
                            self.dropped_stale_objects.saturating_add(skipped);
                        self.next_seq = track.next_seq;
                    } else if self
                        .last_delivered_group
                        .is_some_and(|lg| obj.group_id < lg)
                    {
                        // Out-of-order late frame from an older group within `max_lag_groups`:
                        // drop monotonically so group playback never moves backwards (H14).
                        self.dropped_stale_objects = self.dropped_stale_objects.saturating_add(1);
                        self.next_seq = seq.saturating_add(1);
                        continue;
                    } else if self
                        .last_delivered_group
                        .is_some_and(|lg| obj.group_id > lg)
                        && obj.object_id != 0
                    {
                        // M17: A new group MUST start on a keyframe (`object_id == 0`) so
                        // subscribers never receive undecodable mid-GOP delta frames on group
                        // transitions!
                        self.awaiting_keyframe = true;
                        self.dropped_stale_objects = self.dropped_stale_objects.saturating_add(1);
                        self.next_seq = seq.saturating_add(1);
                        continue;
                    } else if self.last_delivered_group == Some(obj.group_id)
                        && self
                            .last_delivered_object_id
                            .is_some_and(|lo| obj.object_id <= lo)
                    {
                        // M17: Drop duplicate or out-of-order `object_id` within the same group.
                        self.dropped_stale_objects = self.dropped_stale_objects.saturating_add(1);
                        self.next_seq = seq.saturating_add(1);
                        continue;
                    } else {
                        self.next_seq = seq.saturating_add(1);
                        self.last_delivered_group = Some(obj.group_id);
                        self.last_delivered_object_id = Some(obj.object_id);
                        return Some(obj.clone());
                    }
                }
            }
            notified.await;
        }
    }
}

/// Handles a native QUIC connection negotiated with ALPN `moq-00`.
///
/// Lightweight GateAegis binary framing on QUIC bidirectional control streams:
/// - **Subscribe (`0x01`)**: client sends `[0x01][2B ns_len][ns][2B track_len][track]`. Server
///   replies immediately with `[4B subscription_id BE]` followed by reliable stream object frames
///   `[8B group_id BE][8B object_id BE][1B priority][4B payload_len BE][payload]`. Objects marked
///   `datagram = true` that fit peer MTU are delivered over RFC 9221 QUIC unreliable datagrams as
///   `[4B subscription_id BE][8B group_id BE][8B object_id BE][1B priority][4B payload_len BE][payload]`
///   (M5).
/// - **Publish (`0x02`)**: client sends `[0x02][2B ns_len][ns][2B track_len][track]` followed by
///   object frames `[8B group_id BE][8B object_id BE][1B priority][1B datagram][4B payload_len BE][payload]`.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub async fn handle_moq_quic_connection(
    conn: quinn::Connection,
    listener_id: String,
    policy: MoqAccessPolicy,
    has_client_cert: bool,
    peer_spiffe_id: Option<String>,
    relay: Arc<MoqRelay>,
    shutdown: watch::Receiver<bool>,
    drain: watch::Receiver<bool>,
) {
    handle_moq_quic_connection_with_security(
        conn,
        listener_id,
        policy,
        has_client_cert,
        peer_spiffe_id,
        relay,
        shutdown,
        drain,
        None,
    )
    .await;
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) async fn handle_moq_quic_connection_with_security(
    conn: quinn::Connection,
    listener_id: String,
    policy: MoqAccessPolicy,
    has_client_cert: bool,
    peer_spiffe_id: Option<String>,
    relay: Arc<MoqRelay>,
    mut shutdown: watch::Receiver<bool>,
    mut drain: watch::Receiver<bool>,
    observation: Option<(Arc<crate::metrics::ServerMetrics>, u64)>,
) {
    let next_sub_id = Arc::new(AtomicU32::new(1));
    let mut stream_tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = wait_moq_shutdown(&mut shutdown) => break,
            () = wait_moq_shutdown(&mut drain) => break,
            _ = conn.closed() => break,
            Some(_) = stream_tasks.join_next(), if !stream_tasks.is_empty() => {}
            bi = conn.accept_bi() => {
                let Ok((mut send, mut recv)) = bi else {
                    break;
                };
                if stream_tasks.len() >= MAX_STREAMS_PER_CONN {
                    if let Some((metrics, generation)) = &observation {
                        metrics.security("moq", &listener_id, *generation, Some(conn.remote_address().ip())).limit("moq_stream_limit");
                    }
                    let _ = send.reset(0x01u32.into());
                    let _ = recv.stop(0x01u32.into());
                    continue;
                }
                let relay = Arc::clone(&relay);
                let conn_c = conn.clone();
                let mut sh = shutdown.clone();
                let mut dr = drain.clone();
                let lid = listener_id.clone();
                let pol = policy.clone();
                let peer_spiffe = peer_spiffe_id.clone();
                let sub_id_gen = Arc::clone(&next_sub_id);
                let observation = observation.clone();

                stream_tasks.spawn(async move {
                    let mut op = [0u8; 1];
                    if tokio::time::timeout(STREAM_READ_TIMEOUT, recv.read_exact(&mut op))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .is_none()
                    {
                        return;
                    }
                    let Some(ns) = read_len_prefixed_utf8(&mut recv, 128).await else {
                        return;
                    };
                    let Some(track) = read_len_prefixed_utf8(&mut recv, 128).await else {
                        return;
                    };
                    match op[0] {
                        0x01 => {
                            if !pol.can_subscribe(&ns) {
                                if let Some((metrics, generation)) = &observation {
                                    metrics.security("moq", &lid, *generation, Some(conn_c.remote_address().ip())).deny("moq_subscribe_denied");
                                }
                                let _ = send.reset(0x03u32.into());
                                return;
                            }
                            let Some(mut sub) =
                                relay.try_subscribe_for_listener(&lid, &ns, &track)
                            else {
                                let _ = send.reset(0x04u32.into());
                                return;
                            };
                            let sub_id = sub_id_gen.fetch_add(1, Ordering::Relaxed);
                            let sub_id_bytes = sub_id.to_be_bytes();
                            let id_write = tokio::select! {
                                biased;
                                () = wait_moq_shutdown(&mut sh) => break_flag_err(),
                                () = wait_moq_shutdown(&mut dr) => break_flag_err(),
                                _ = conn_c.closed() => break_flag_err(),
                                res = tokio::time::timeout(
                                    STREAM_WRITE_TIMEOUT,
                                    send.write_all(&sub_id_bytes),
                                ) => res.is_ok_and(|r| r.is_ok()),
                            };
                            if !id_write {
                                return;
                            }
                            loop {
                                let obj_opt = tokio::select! {
                                    biased;
                                    () = wait_moq_shutdown(&mut sh) => break,
                                    () = wait_moq_shutdown(&mut dr) => break,
                                    _ = conn_c.closed() => break,
                                    _ = send.stopped() => break,
                                    obj = sub.recv() => obj,
                                };
                                let Some(obj) = obj_opt else {
                                    break;
                                };
                                let Ok(plen) = u32::try_from(obj.payload.len()) else {
                                    continue;
                                };
                                // M16: Charge BOTH reliable stream sends AND datagram copies
                                // against the application-layer `inflight_send_budget` (distinct
                                // from QUIC transport stream/datagram send windows) via
                                // non-blocking `try_acquire_many_owned`. If saturated, IMMEDIATELY
                                // drop `obj` BEFORE awaiting capacity so evicted payloads are
                                // NEVER retained uncharged in memory, and resynchronize cleanly on
                                // the next strictly newer keyframe!
                                let is_datagram = obj.datagram
                                    && conn_c
                                        .max_datagram_size()
                                        .is_some_and(|m| m >= 25 + obj.payload.len());
                                let send_cost = u32::try_from(
                                    obj.payload
                                        .len()
                                        .saturating_add(if is_datagram { 25 } else { 0 })
                                        .max(1),
                                )
                                .unwrap_or(u32::MAX);
                                let max_send_cap =
                                    relay.cfg.max_bytes_total.clamp(1, u32::MAX as usize);
                                if (send_cost as usize) > max_send_cap {
                                    drop(obj);
                                    sub.force_resync_keyframe();
                                    continue;
                                }
                                let Ok(send_permit) = Arc::clone(&relay.inflight_send_budget)
                                    .try_acquire_many_owned(send_cost)
                                else {
                                    drop(obj);
                                    sub.force_resync_keyframe();
                                    let woke = tokio::select! {
                                        biased;
                                        () = wait_moq_shutdown(&mut sh) => false,
                                        () = wait_moq_shutdown(&mut dr) => false,
                                        _ = conn_c.closed() => false,
                                        res = tokio::time::timeout(
                                            STREAM_WRITE_TIMEOUT,
                                            Arc::clone(&relay.inflight_send_budget).acquire_owned(),
                                        ) => res.is_ok_and(|r| r.is_ok()),
                                    };
                                    if !woke {
                                        break;
                                    }
                                    continue;
                                };
                                if is_datagram {
                                    let mut dg = Vec::new();
                                    if dg.try_reserve_exact(25 + obj.payload.len()).is_err() {
                                        drop(obj);
                                        drop(send_permit);
                                        sub.force_resync_keyframe();
                                        continue;
                                    }
                                    dg.extend_from_slice(&sub_id.to_be_bytes());
                                    dg.extend_from_slice(&obj.group_id.to_be_bytes());
                                    dg.extend_from_slice(&obj.object_id.to_be_bytes());
                                    dg.push(obj.priority);
                                    dg.extend_from_slice(&plen.to_be_bytes());
                                    dg.extend_from_slice(&obj.payload);
                                    let _ = conn_c.send_datagram(Bytes::from(dg));
                                    drop(obj);
                                    drop(send_permit);
                                    continue;
                                }
                                let mut hdr = [0u8; 21];
                                hdr[..8].copy_from_slice(&obj.group_id.to_be_bytes());
                                hdr[8..16].copy_from_slice(&obj.object_id.to_be_bytes());
                                hdr[16] = obj.priority;
                                hdr[17..21].copy_from_slice(&plen.to_be_bytes());
                                let wrote_ok = tokio::select! {
                                    biased;
                                    () = wait_moq_shutdown(&mut sh) => false,
                                    () = wait_moq_shutdown(&mut dr) => false,
                                    _ = conn_c.closed() => false,
                                    res = tokio::time::timeout(STREAM_WRITE_TIMEOUT, async {
                                        send.write_all(&hdr).await?;
                                        send.write_all(&obj.payload).await
                                    }) => res.is_ok_and(|r| r.is_ok()),
                                };
                                drop(obj);
                                drop(send_permit);
                                if !wrote_ok {
                                    break;
                                }
                            }
                            let _ = send.finish();
                        }
                        0x02 => {
                            if !pol.can_publish(&ns, has_client_cert, peer_spiffe.as_deref()) {
                                if let Some((metrics, generation)) = &observation {
                                    metrics.security("moq", &lid, *generation, Some(conn_c.remote_address().ip())).deny("moq_publish_denied");
                                }
                                let _ = send.reset(0x03u32.into());
                                let _ = recv.stop(0x03u32.into());
                                return;
                            }
                            // H12: Acquire exclusive active publisher ownership for this track so
                            // another session cannot interleave or hijack frames on the same track.
                            let Some(pub_guard) =
                                relay.try_acquire_publisher(&lid, &ns, &track)
                            else {
                                let _ = send.reset(0x06u32.into());
                                let _ = recv.stop(0x06u32.into());
                                return;
                            };
                            loop {
                                let mut hdr = [0u8; 22];
                                let read_res = tokio::select! {
                                    biased;
                                    () = wait_moq_shutdown(&mut sh) => break,
                                    () = wait_moq_shutdown(&mut dr) => break,
                                    _ = conn_c.closed() => break,
                                    res = tokio::time::timeout(STREAM_READ_TIMEOUT, recv.read_exact(&mut hdr)) => res,
                                };
                                if !matches!(read_res, Ok(Ok(()))) {
                                    break;
                                }
                                let group_id = u64::from_be_bytes([
                                    hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
                                ]);
                                let object_id = u64::from_be_bytes([
                                    hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14],
                                    hdr[15],
                                ]);
                                let priority = hdr[16];
                                let datagram = hdr[17] != 0;
                                let plen = usize::try_from(u32::from_be_bytes([
                                    hdr[18], hdr[19], hdr[20], hdr[21],
                                ]))
                                .unwrap_or(usize::MAX);
                                if plen == 0 || plen > MAX_WIRE_OBJECT_BYTES {
                                    let _ = recv.stop(0x05u32.into());
                                    break;
                                }
                                // H13: Charge both payload length AND scratch buffer overhead to
                                // the global read budget so tiny-frame floods cannot bypass it.
                                let Ok(charged_budget) =
                                    u32::try_from(plen.saturating_add(WIRE_SCRATCH_BYTES))
                                else {
                                    break;
                                };
                                let Ok(_budget_permit) = Arc::clone(&relay.read_budget)
                                    .try_acquire_many_owned(charged_budget)
                                else {
                                    let _ = recv.stop(0x04u32.into());
                                    break;
                                };
                                // Read incrementally in <= 64 KiB chunks under a SINGLE total
                                // per-object deadline + drain watch so slow-drip peers cannot
                                // hold read permits indefinitely (H13).
                                let Some(buf) = read_chunked_payload(
                                    &mut recv,
                                    plen,
                                    &conn_c,
                                    &mut sh,
                                    &mut dr,
                                )
                                .await
                                else {
                                    break;
                                };
                                let _ = relay.publish_with_guard(
                                    &pub_guard,
                                    MoqObject {
                                        group_id,
                                        object_id,
                                        priority,
                                        datagram,
                                        payload: Bytes::from(buf),
                                    },
                                );
                            }
                        }
                        _ => {
                            let _ = send.reset(0x02u32.into());
                        }
                    }
                });
            }
        }
    }
    stream_tasks.abort_all();
    while stream_tasks.join_next().await.is_some() {}
    conn.close(0u32.into(), b"moq session closed");
}

async fn read_chunked_payload(
    recv: &mut quinn::RecvStream,
    total_len: usize,
    conn: &quinn::Connection,
    shutdown: &mut watch::Receiver<bool>,
    drain: &mut watch::Receiver<bool>,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = vec![0u8; WIRE_SCRATCH_BYTES];
    let deadline = tokio::time::Instant::now() + STREAM_READ_TIMEOUT;
    while out.len() < total_len {
        let rem = total_len - out.len();
        let step = rem.min(WIRE_READ_CHUNK_BYTES).min(scratch.len());
        let read_res = tokio::select! {
            biased;
            () = wait_moq_shutdown(shutdown) => return None,
            () = wait_moq_shutdown(drain) => return None,
            _ = conn.closed() => return None,
            res = tokio::time::timeout_at(deadline, recv.read(&mut scratch[..step])) => res,
        };
        match read_res {
            Ok(Ok(Some(0) | None) | Err(_)) | Err(_) => return None,
            Ok(Ok(Some(n))) => {
                // M16: Grow `out` geometrically WITHOUT EVER exceeding `total_len` capacity so
                // allocated heap never exceeds the charged `read_budget`!
                let needed_len = out.len().saturating_add(n);
                if needed_len > out.capacity() {
                    let target_cap = needed_len
                        .max(out.capacity().saturating_mul(2))
                        .min(total_len);
                    out.try_reserve_exact(target_cap.saturating_sub(out.len()))
                        .ok()?;
                }
                out.extend_from_slice(&scratch[..n]);
            }
        }
    }
    Some(out)
}

const fn break_flag_err() -> bool {
    false
}

async fn wait_moq_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&s| s).await;
}

async fn read_len_prefixed_utf8(recv: &mut quinn::RecvStream, max_len: usize) -> Option<String> {
    let mut lb = [0u8; 2];
    tokio::time::timeout(STREAM_READ_TIMEOUT, recv.read_exact(&mut lb))
        .await
        .ok()?
        .ok()?;
    let len = usize::from(u16::from_be_bytes(lb));
    if len == 0 || len > max_len {
        return None;
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(STREAM_READ_TIMEOUT, recv.read_exact(&mut buf))
        .await
        .ok()?
        .ok()?;
    String::from_utf8(buf).ok()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn moq_relay_fans_out_skips_stale_groups_and_handles_out_of_order_late_frames() {
        let relay = MoqRelay::new(MoqRelayConfig {
            max_groups_per_track: 8,
            max_lag_groups: 1,
            max_bytes_total: 1024 * 1024,
            max_tracks: 2,
            max_objects_per_track: 64,
            max_objects_total: 256,
        });

        let mut sub = relay.subscribe("live", "video0");

        // Empty payload is rejected (H13).
        assert!(!relay.publish(
            "live",
            "video0",
            MoqObject {
                group_id: 1,
                object_id: 0,
                priority: 0,
                datagram: false,
                payload: Bytes::new(),
            },
        ));

        // Publish groups 1..=4 before subscriber reads.
        // With `max_lag_groups = 1` and latest = 4, min fresh group is `4 - 1 = 3`: groups 1 & 2
        // are skipped and playback resumes at GOP 3 keyframe (`object_id == 0`).
        for gid in 1..=4u64 {
            assert!(relay.publish(
                "live",
                "video0",
                MoqObject {
                    group_id: gid,
                    object_id: 0,
                    priority: 0,
                    datagram: false,
                    payload: Bytes::from(format!("GOP-{gid}")),
                },
            ));
        }

        let first = sub.recv().await.expect("first fresh");
        assert_eq!(first.group_id, 3);
        assert_eq!(first.payload.as_ref(), b"GOP-3");
        assert_eq!(sub.dropped_stale_objects(), 2);

        let second = sub.recv().await.expect("second");
        assert_eq!(second.group_id, 4);
        assert_eq!(second.payload.as_ref(), b"GOP-4");

        // Late out-of-order stale frame (group 1) arrives after subscriber already consumed GOP 4:
        // must be dropped monotonically without re-delivering GOP 3 or GOP 4 (H14)!
        assert!(relay.publish(
            "live",
            "video0",
            MoqObject {
                group_id: 1,
                object_id: 9,
                priority: 1,
                datagram: false,
                payload: Bytes::from_static(b"LATE-OLD"),
            },
        ));
        assert!(relay.publish(
            "live",
            "video0",
            MoqObject {
                group_id: 5,
                object_id: 0,
                priority: 0,
                datagram: false,
                payload: Bytes::from_static(b"GOP-5"),
            },
        ));
        let third = sub.recv().await.expect("third");
        assert_eq!(third.group_id, 5);
        assert_eq!(third.payload.as_ref(), b"GOP-5");
        assert_eq!(sub.dropped_stale_objects(), 3);

        // Enforce `max_tracks = 2` on subscribe path too (H13).
        let sub2 = relay
            .try_subscribe_for_listener("default", "live", "audio0")
            .expect("second track allowed");
        assert!(
            relay
                .try_subscribe_for_listener("default", "live", "overflow")
                .is_none(),
            "third track must be rejected by max_tracks"
        );
        drop(sub2);
        // Idle empty track `audio0` was reclaimed on drop so a new track can now subscribe!
        assert!(
            relay
                .try_subscribe_for_listener("default", "live", "audio1")
                .is_some()
        );
    }

    #[test]
    fn moq_track_key_and_policy_enforce_fail_closed_isolation() {
        let default_pol = MoqAccessPolicy::default();
        assert!(!default_pol.can_publish("live", true, None));
        assert!(!default_pol.can_subscribe("live"));

        let strict_pol = MoqAccessPolicy {
            publish_namespaces: vec!["ingest".into()],
            subscribe_namespaces: vec!["live".into()],
            require_mtls_for_publish: true,
            publish_spiffe_ids: vec!["spiffe://studio.example/encoder-1".into()],
        };
        assert!(!strict_pol.can_publish("ingest", false, None));
        assert!(!strict_pol.can_publish("ingest", true, None));
        assert!(!strict_pol.can_publish("ingest", true, Some("spiffe://studio.example/other")));
        assert!(strict_pol.can_publish("ingest", true, Some("spiffe://studio.example/encoder-1")));
        assert!(!strict_pol.can_publish("live", true, Some("spiffe://studio.example/encoder-1")));
        assert!(strict_pol.can_subscribe("live"));
        assert!(!strict_pol.can_subscribe("ingest"));

        // Slash collision test: `("a/b", "c")` != `("a", "b/c")`.
        assert_ne!(
            MoqTrackKey::new("l1", "a/b", "c"),
            MoqTrackKey::new("l1", "a", "b/c")
        );
        // Listener isolation test.
        assert_ne!(
            MoqTrackKey::new("l1", "live", "cam1"),
            MoqTrackKey::new("l2", "live", "cam1")
        );
    }
}
