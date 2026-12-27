//! Memory-bounded GCRA (Generic Cell Rate Algorithm) rate limiter protecting GateAegis routes
//! against abusive traffic bursts with fixed-size hashed keys, IPv6 `/64` prefix canonicalization,
//! O(1)-amortized expired cleanup, and non-resetting overflow fallback.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderName, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::body::GateBody;
use crate::http_sec::IpNet;

const OVERFLOW_BUCKET_KEY: [u8; 32] = [0xff; 32];

/// Keying strategy for per-client / per-header / global rate limiting.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RateLimitKey {
    /// Rate-limit per canonical client IP (IPv4 `/32`, IPv6 `/64`; default).
    #[default]
    ClientIp,
    /// Rate-limit per value of a specific request header (falls back to client IP when absent).
    Header {
        /// Lowercase HTTP header name.
        name: String,
    },
    /// Shared global bucket across all requests matching the route.
    Global,
}

/// Declarative GCRA rate limit configuration.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Sustained requests per second (`>= 1`).
    pub requests_per_second: u32,
    /// Burst allowance (`>= 1`).
    pub burst: u32,
    /// Partition key strategy (default `client_ip`).
    #[serde(default)]
    pub key: RateLimitKey,
    /// Hard upper bound on tracked distinct keys (default `65536`).
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
}

const fn default_max_entries() -> usize {
    65_536
}

/// Decision produced by [`RateLimiter::check`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimitDecision {
    /// Whether the request is allowed to proceed.
    pub allowed: bool,
    /// Configured burst limit.
    pub limit: u32,
    /// Approximate remaining burst tokens.
    pub remaining: u32,
    /// Suggested retry delay in whole seconds when rejected.
    pub retry_after_secs: u64,
}

struct RateLimiterState {
    /// Fixed 32-byte SHA-256 key -> Theoretical Arrival Time (nanoseconds since `epoch`).
    tats: HashMap<[u8; 32], u64>,
    /// Ring queue enabling O(1)-amortized expired reclamation without full O(N) mutex scans (H-9).
    ring: VecDeque<[u8; 32]>,
}

/// Thread-safe, fixed-key-size, memory-bounded GCRA rate limiter.
pub struct RateLimiter {
    emission_interval_ns: u64,
    delay_tolerance_ns: u64,
    burst: u32,
    key_kind: RateLimitKey,
    max_entries: usize,
    epoch: Instant,
    state: Mutex<RateLimiterState>,
}

impl RateLimiter {
    /// Creates a new GCRA [`RateLimiter`] from validated [`RateLimitConfig`].
    pub fn new(cfg: &RateLimitConfig) -> Self {
        let rps = u64::from(cfg.requests_per_second.max(1));
        let burst = cfg.burst.max(1);
        let emission_interval_ns = (1_000_000_000u64 / rps).max(1);
        let delay_tolerance_ns = emission_interval_ns.saturating_mul(u64::from(burst));
        Self {
            emission_interval_ns,
            delay_tolerance_ns,
            burst,
            key_kind: cfg.key.clone(),
            max_entries: cfg.max_entries.max(64),
            epoch: Instant::now(),
            state: Mutex::new(RateLimiterState {
                tats: HashMap::new(),
                ring: VecDeque::new(),
            }),
        }
    }

    /// Evaluates GCRA for the request identified by `(client_ip, headers)`.
    pub fn check(&self, client_ip: IpAddr, headers: &HeaderMap) -> RateLimitDecision {
        let key_hash = self.compute_key_hash(client_ip, headers);
        let now_ns = u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX);

        self.check_at(key_hash, now_ns)
    }

    fn check_at(&self, key_hash: [u8; 32], now_ns: u64) -> RateLimitDecision {
        // Fail-closed if the internal mutex was ever poisoned so throttling controls never
        // degrade silently into allow-all mode.
        let Ok(mut st) = self.state.lock() else {
            tracing::error!("GCRA rate limiter lock poisoned; failing closed");
            return RateLimitDecision {
                allowed: false,
                limit: self.burst,
                remaining: 0,
                retry_after_secs: 1,
            };
        };

        // Determine active bucket key: if the table is full, reclaim up to 16 expired entries in
        // O(1) time; if still full with active throttled entries, route unknown rotating keys into
        // the shared `OVERFLOW_BUCKET_KEY` rather than evicting active throttled attackers (H-9).
        let slot = if let Some(slot) = st.tats.get_mut(&key_hash) {
            slot
        } else {
            if st.tats.len() >= self.max_entries {
                for _ in 0..16 {
                    let Some(candidate) = st.ring.pop_front() else {
                        break;
                    };
                    if let Some(&tat) = st.tats.get(&candidate) {
                        if tat <= now_ns {
                            st.tats.remove(&candidate);
                            if st.tats.len() < self.max_entries {
                                break;
                            }
                        } else {
                            st.ring.push_back(candidate);
                        }
                    }
                }
            }
            if st.tats.len() >= self.max_entries {
                st.tats.entry(OVERFLOW_BUCKET_KEY).or_insert(now_ns)
            } else {
                st.ring.push_back(key_hash);
                st.tats.entry(key_hash).or_insert(now_ns)
            }
        };

        let tat = (*slot).max(now_ns);
        let new_tat = tat.saturating_add(self.emission_interval_ns);
        let allow_at = new_tat.saturating_sub(self.delay_tolerance_ns);

        if now_ns < allow_at {
            let wait_ns = allow_at.saturating_sub(now_ns);
            let retry_after_secs = wait_ns.div_ceil(1_000_000_000).max(1);
            return RateLimitDecision {
                allowed: false,
                limit: self.burst,
                remaining: 0,
                retry_after_secs,
            };
        }

        *slot = new_tat;
        let diff_ns = now_ns
            .saturating_add(self.delay_tolerance_ns)
            .saturating_sub(new_tat);
        let remaining = u32::try_from(diff_ns / self.emission_interval_ns)
            .unwrap_or(self.burst)
            .min(self.burst);

        RateLimitDecision {
            allowed: true,
            limit: self.burst,
            remaining,
            retry_after_secs: 0,
        }
    }

    fn compute_key_hash(&self, client_ip: IpAddr, headers: &HeaderMap) -> [u8; 32] {
        let mut hasher = Sha256::new();
        match &self.key_kind {
            RateLimitKey::Global => {
                hasher.update(b"global");
            }
            RateLimitKey::ClientIp => {
                hasher.update(b"ip:");
                hash_canonical_client_ip(&mut hasher, client_ip);
            }
            RateLimitKey::Header { name } => {
                if let Some(val) = headers.get(name.as_str())
                    && !val.is_empty()
                {
                    hasher.update(b"hdr:");
                    hasher.update(name.as_bytes());
                    hasher.update(b":");
                    hasher.update(val.as_bytes());
                } else {
                    hasher.update(b"ip:");
                    hash_canonical_client_ip(&mut hasher, client_ip);
                }
            }
        }
        hasher.finalize().into()
    }
}

/// Canonicalizes IPv4 to `/32` and IPv6 to `/64` prefix so a single `/64` IPv6 host cannot bypass
/// rate limits by rotating `/128` interface IDs (H-9).
fn hash_canonical_client_ip(hasher: &mut Sha256, ip: IpAddr) {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            hasher.update(b"v4");
            hasher.update(v4.octets());
        }
        IpAddr::V6(v6) => {
            hasher.update(b"v6");
            // Mask to upper 64 bits (`/64` subnet).
            let octets = v6.octets();
            hasher.update(&octets[..8]);
        }
    }
}

/// Resolves the effective client IP for rate limiting: when `from_trusted_proxy` is `true`, walks
/// `X-Forwarded-For` from right to left and returns the rightmost IP outside `trusted_proxies`
/// (preventing shared-bucket 429 outages behind L7 load balancers while ignoring spoofed leftmost
/// client XFF entries, H-9).
pub fn extract_rate_limit_client_ip(
    peer_ip: IpAddr,
    from_trusted_proxy: bool,
    trusted_proxies: &[IpNet],
    headers: &HeaderMap,
) -> IpAddr {
    if !from_trusted_proxy {
        return peer_ip.to_canonical();
    }
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(raw) = value.to_str() else { continue };
        for item in raw.rsplit(',') {
            let Ok(addr) = item.trim().parse::<IpAddr>() else {
                continue;
            };
            let ip = addr.to_canonical();
            if !trusted_proxies.iter().any(|net| net.contains(ip)) {
                return ip;
            }
        }
    }
    peer_ip.to_canonical()
}

/// Builds a standard `429 Too Many Requests` response with `Retry-After` and `X-RateLimit-*`
/// headers.
pub fn rate_limit_exceeded_response(decision: RateLimitDecision) -> Response<GateBody> {
    let mut resp = Response::new(GateBody::full(Bytes::from_static(b"rate limit exceeded")));
    *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(decision.retry_after_secs));
    resp.headers_mut().insert(
        HeaderName::from_static("x-ratelimit-limit"),
        HeaderValue::from(decision.limit),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("x-ratelimit-remaining"),
        HeaderValue::from_static("0"),
    );
    resp
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn gcra_enforces_burst_ipv6_64_canonicalization_and_overflow_protection() {
        let limiter = RateLimiter::new(&RateLimitConfig {
            requests_per_second: 1,
            burst: 2,
            key: RateLimitKey::ClientIp,
            max_entries: 64,
        });
        let headers = HeaderMap::new();
        let v6_a: IpAddr = "2001:db8:abcd:1::1".parse().expect("v6");
        let v6_b: IpAddr = "2001:db8:abcd:1::9999".parse().expect("v6");
        assert!(limiter.check(v6_a, &headers).allowed);
        assert!(limiter.check(v6_b, &headers).allowed);
        // Same `/64` prefix -> 3rd request MUST be throttled (H-9)!
        assert!(!limiter.check(v6_b, &headers).allowed);

        // Flooding 200 distinct IPv4s never exceeds `max_entries + 1` (overflow bucket) AND never
        // resets `v6_a`'s active throttled bucket!
        for i in 0..200u8 {
            let ip = IpAddr::from([10, 0, 0, i]);
            let _ = limiter.check(ip, &headers);
        }
        assert!(limiter.state.lock().expect("lock").tats.len() <= 65);
        assert!(!limiter.check(v6_a, &headers).allowed);
    }

    #[test]
    fn extracts_rightmost_untrusted_client_ip_behind_trusted_proxy() {
        let trusted = vec![IpNet::parse("10.0.0.0/8").expect("cidr")];
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("9.9.9.9, 198.51.100.42"),
        );
        headers.append("x-forwarded-for", HeaderValue::from_static("10.0.0.5"));
        let client =
            extract_rate_limit_client_ip("10.0.0.1".parse().expect("ip"), true, &trusted, &headers);
        assert_eq!(client, "198.51.100.42".parse::<IpAddr>().expect("ip"));
    }

    #[test]
    fn overflow_debt_survives_reclamation_and_refill() {
        let limiter = RateLimiter::new(&RateLimitConfig {
            requests_per_second: 1,
            burst: 1,
            key: RateLimitKey::Global,
            max_entries: 64,
        });
        for n in 0..64 {
            assert!(limiter.check_at([n; 32], 0).allowed);
        }
        let now = 750_000_000;
        assert!(limiter.check_at([65; 32], now).allowed);
        assert!(!limiter.check_at([66; 32], now).allowed);
        // Reclaim the original keys. The overflow entry is never a ring candidate.
        for n in 67..140 {
            let _ = limiter.check_at([n; 32], 1_000_000_000);
        }
        assert!(!limiter.check_at([141; 32], 1_000_000_000).allowed);
        assert!(limiter.check_at([141; 32], 1_750_000_000).allowed);
        let state = limiter.state.lock().expect("state");
        assert!(!state.ring.contains(&OVERFLOW_BUCKET_KEY));
        assert_eq!(state.ring.len(), 63);
        assert_eq!(state.tats.len(), 64);
    }

    #[test]
    fn forwarded_values_are_visited_from_the_right_without_collecting() {
        let trusted = [IpNet::parse("10.0.0.0/8").expect("cidr")];
        let peer = IpAddr::from([10, 0, 0, 1]);
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("192.0.2.5"));
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("192.0.2.6, ::ffff:192.0.2.7, bad, 10.0.0.2"),
        );
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(&[0xff]).expect("obs-text"),
        );
        assert_eq!(
            extract_rate_limit_client_ip(peer, true, &trusted, &headers),
            IpAddr::from([192, 0, 2, 7])
        );
        assert_eq!(
            extract_rate_limit_client_ip(peer, false, &trusted, &headers),
            peer
        );
    }
}
