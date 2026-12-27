//! DNS rebinding & Server-Side Request Forgery (SSRF) defense for outbound upstream dialing.
//!
//! By default (`allow_private_ips = false`), GateAegis refuses to dial loopback, RFC 1918
//! private networks, CGNAT, link-local / cloud metadata (`169.254.169.254`), IPv6 ULA/link-local,
//! NAT64/6to4 embedded private addresses, multicast, and reserved ranges unless explicitly
//! permitted via `allow_private_ips = true` or `allowed_cidrs`.
//!
//! DNS resolution is always performed immediately before connecting and callers MUST dial the
//! validated [`SocketAddr`] returned here (never re-resolving the hostname).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::Error;
use crate::http_sec::IpNet;

/// Outbound IP allow/deny policy enforced on every upstream TCP/FastCGI dial.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SsrfPolicy {
    /// Permit private, loopback, and link-local IP addresses (for internal datacenter upstreams).
    pub allow_private_ips: bool,
    /// Explicit CIDR prefixes permitted even when `allow_private_ips` is `false`.
    pub allowed_cidrs: Vec<IpNet>,
}

impl SsrfPolicy {
    /// Returns `Ok(())` if `ip` is permitted by this policy, or `Err(Error::ConfigValidation)` /
    /// SSRF rejection error otherwise.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), Error> {
        let canonical = ip.to_canonical();
        if self.allow_private_ips {
            return Ok(());
        }
        if self.allowed_cidrs.iter().any(|net| net.contains(canonical)) {
            return Ok(());
        }
        if is_globally_routable_ip(canonical) {
            Ok(())
        } else {
            Err(Error::ConfigValidation(format!(
                "SSRF defense blocked outbound connection to non-global IP '{canonical}' (set allow_private_ips = true or add allowed_cidrs for internal upstreams)"
            )))
        }
    }
}

/// Returns `true` strictly for globally routable unicast IPv4 / IPv6 addresses.
///
/// Rejects loopback, RFC 1918 private, RFC 6598 CGNAT (`100.64.0.0/10`), link-local / cloud IMDS
/// (`169.254.0.0/16`, `fe80::/10`), unspecified, multicast, documentation, benchmarking,
/// reserved/broadcast, IPv6 ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), and
/// 6to4 (`2002::/16`) wrapping non-global IPv4 addresses.
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if a == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT / shared address space)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return false;
    }
    // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
    if a == 169 && b == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false;
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    if a >= 224 {
        return false;
    }
    true
}

fn is_globally_routable_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // :: (unspecified) and ::1 (loopback)
    if v6.is_unspecified() || v6.is_loopback() {
        return false;
    }
    // ff00::/8 (multicast)
    if (segs[0] & 0xff00) == 0xff00 {
        return false;
    }
    // fe80::/10 (link-local) and fec0::/10 (deprecated site-local)
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // fc00::/7 (ULA unique local)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // 2001:db8::/32 (documentation) & 3fff::/20 (RFC 9637 documentation)
    if (segs[0] == 0x2001 && segs[1] == 0x0db8) || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0) {
        return false;
    }
    // 100::/64 (RFC 6666 discard-only)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return false;
    }
    // 2001:2::/48 (RFC 5180 benchmarking), 2001:10::/28 & 2001:20::/28 (ORCHID / ORCHIDv2)
    if segs[0] == 0x2001
        && ((segs[1] == 0x0002 && segs[2] == 0)
            || (segs[1] & 0xfff0) == 0x0010
            || (segs[1] & 0xfff0) == 0x0020)
    {
        return false;
    }
    // 5f00::/16 (RFC 9602 SRv6 SIDs)
    if segs[0] == 0x5f00 {
        return false;
    }
    // 64:ff9b::/96 (RFC 6052 well-known NAT64) & 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        return false;
    }
    // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated): inspect embedded IPv4 address.
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        let [a, b] = segs[6].to_be_bytes();
        let [c, d] = segs[7].to_be_bytes();
        return is_globally_routable_v4(Ipv4Addr::new(a, b, c, d));
    }
    // 2002::/16 (6to4): inspect embedded IPv4 address.
    if segs[0] == 0x2002 {
        let [a, b] = segs[1].to_be_bytes();
        let [c, d] = segs[2].to_be_bytes();
        return is_globally_routable_v4(Ipv4Addr::new(a, b, c, d));
    }
    // 2001::/32 (Teredo) and ::ffff:0:0/96 / ::/96 (IPv4-compatible deprecated)
    !((segs[0] == 0x2001 && segs[1] == 0x0000)
        || (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0))
}

const DNS_CACHE_CAPACITY: usize = 512;

// No allocation for an IP literal. Cache hits share multi-address results
// without holding the table lock during policy checks or dialing.
#[derive(Clone, Debug)]
pub(crate) enum DnsCandidates {
    One(SocketAddr),
    Many(Arc<[SocketAddr]>),
}

impl std::ops::Deref for DnsCandidates {
    type Target = [SocketAddr];
    fn deref(&self) -> &Self::Target {
        match self {
            Self::One(addr) => std::slice::from_ref(addr),
            Self::Many(addrs) => addrs,
        }
    }
}

#[derive(Debug, Default)]
struct DnsTable {
    by_name: HashMap<String, (Instant, DnsCandidates)>,
    // Conservative lower bound. Removing a name may make the next sweep
    // early but cannot postpone expiry of any retained address.
    oldest: Option<Instant>,
}

/// Short-TTL validated DNS cache preventing per-request `spawn_blocking` `getaddrinfo` overhead
/// while enforcing [`SsrfPolicy`] on every resolution and supporting immediate invalidation on
/// dial failure.
#[derive(Debug)]
pub struct ValidatedDnsCache {
    ttl: Duration,
    entries: Mutex<DnsTable>,
}

impl ValidatedDnsCache {
    /// Creates a new cache with the given entry TTL (e.g. 2 seconds).
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::default(),
        }
    }

    /// Resolves and validates `endpoint`, returning a cached result if fresh and valid.
    pub async fn resolve(
        &self,
        endpoint: &str,
        policy: &SsrfPolicy,
    ) -> Result<Vec<SocketAddr>, Error> {
        Ok(self.resolve_candidates(endpoint, policy).await?.to_vec())
    }

    pub(crate) async fn resolve_candidates(
        &self,
        endpoint: &str,
        policy: &SsrfPolicy,
    ) -> Result<DnsCandidates, Error> {
        if let Ok(addr) = endpoint.parse::<SocketAddr>() {
            policy.check_ip(addr.ip())?;
            return Ok(DnsCandidates::One(addr));
        }
        let cached = self.entries.lock().ok().and_then(|entries| {
            let (inserted, addrs) = entries.by_name.get(endpoint)?;
            (inserted.elapsed() <= self.ttl).then(|| addrs.clone())
        });
        if let Some(addrs) = cached {
            // Another caller can share this cache with a different policy.
            for addr in addrs.iter() {
                policy.check_ip(addr.ip())?;
            }
            return Ok(addrs);
        }
        let resolved = resolve_and_validate_endpoint(endpoint, policy).await?;
        let addrs = match resolved.as_slice() {
            [addr] => DnsCandidates::One(*addr),
            _ => DnsCandidates::Many(resolved.into()),
        };
        self.remember(endpoint, &addrs);
        Ok(addrs)
    }

    fn remember(&self, endpoint: &str, addrs: &DnsCandidates) {
        if let Ok(mut table) = self.entries.lock() {
            let now = Instant::now();
            let DnsTable { by_name, oldest } = &mut *table;
            if by_name.len() >= DNS_CACHE_CAPACITY
                && oldest.is_some_and(|t| now.duration_since(t) > self.ttl)
            {
                let mut first = now;
                by_name.retain(|_, (ts, _)| {
                    if now.duration_since(*ts) > self.ttl {
                        return false;
                    }
                    first = first.min(*ts);
                    true
                });
                *oldest = Some(first);
            }
            if by_name.len() < DNS_CACHE_CAPACITY || by_name.contains_key(endpoint) {
                oldest.get_or_insert(now);
                by_name.insert(endpoint.to_owned(), (now, addrs.clone()));
            }
        }
    }

    /// Evicts a cached hostname entry (called on TCP dial errors so failover re-resolves promptly).
    pub fn invalidate(&self, endpoint: &str) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.by_name.remove(endpoint);
        }
    }
}

/// Resolves `endpoint` (`ip:port` or `hostname:port`) and validates every returned address against
/// `policy` (fail-closed if any resolved IP violates the policy or resolution yields 0 addresses).
pub async fn resolve_and_validate_endpoint(
    endpoint: &str,
    policy: &SsrfPolicy,
) -> Result<Vec<SocketAddr>, Error> {
    if let Ok(sock) = endpoint.parse::<SocketAddr>() {
        policy.check_ip(sock.ip())?;
        return Ok(vec![sock]);
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host(endpoint)
        .await
        .map_err(|source| Error::Io {
            context: format!("resolving upstream endpoint '{endpoint}'"),
            source,
        })?
        .collect();

    if resolved.is_empty() {
        return Err(Error::ConfigValidation(format!(
            "upstream endpoint '{endpoint}' resolved to zero IP addresses"
        )));
    }

    for addr in &resolved {
        policy.check_ip(addr.ip())?;
    }

    Ok(resolved)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_imds_loopback_and_ipv4_mapped_by_default() {
        let strict = SsrfPolicy::default();
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::169.254.169.254",
            "2002:a9fe:a9fe::1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:127.0.0.1",
            "100::1",
            "2001:2::1",
            "2001:20::1",
            "3fff::1",
            "5f00::1",
        ] {
            let ip: IpAddr = blocked.parse().expect("ip");
            assert!(
                strict.check_ip(ip).is_err(),
                "expected {blocked} to be blocked"
            );
        }

        for allowed in [
            "93.184.216.34",
            "1.1.1.1",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            let ip: IpAddr = allowed.parse().expect("ip");
            assert!(
                strict.check_ip(ip).is_ok(),
                "expected {allowed} to be allowed"
            );
        }
    }

    #[test]
    fn explicit_cidr_and_allow_private_override_safely() {
        let cidr_policy = SsrfPolicy {
            allow_private_ips: false,
            allowed_cidrs: vec![IpNet::parse("10.10.0.0/16").expect("cidr")],
        };
        assert!(
            cidr_policy
                .check_ip("10.10.1.5".parse().expect("ip"))
                .is_ok()
        );
        assert!(
            cidr_policy
                .check_ip("::ffff:10.10.1.5".parse().expect("ip"))
                .is_ok()
        );
        assert!(
            cidr_policy
                .check_ip("169.254.169.254".parse().expect("ip"))
                .is_err()
        );

        let internal = SsrfPolicy {
            allow_private_ips: true,
            allowed_cidrs: Vec::new(),
        };
        assert!(internal.check_ip("127.0.0.1".parse().expect("ip")).is_ok());
    }

    #[tokio::test]
    async fn cached_candidates_keep_order_and_recheck_every_ip() {
        let cache = ValidatedDnsCache::new(Duration::from_secs(60));
        let strict = SsrfPolicy::default();
        let allow = SsrfPolicy {
            allow_private_ips: true,
            ..Default::default()
        };
        let addrs: Arc<[SocketAddr]> = Arc::from([
            SocketAddr::from(([8, 8, 8, 8], 8080)),
            SocketAddr::from(([127, 0, 0, 1], 8080)),
        ]);
        let key = "local.test:8080";
        cache.remember(key, &DnsCandidates::Many(addrs.clone()));
        let cached = cache.resolve_candidates(key, &allow).await.expect("hit");
        assert_eq!(cached.as_ptr(), addrs.as_ptr());
        assert_eq!(cache.resolve(key, &allow).await.expect("owned"), &*addrs);
        assert!(cache.resolve_candidates(key, &strict).await.is_err());
        assert!(matches!(
            cache.resolve_candidates("127.0.0.1:8080", &allow).await,
            Ok(DnsCandidates::One(_))
        ));
        assert!(
            cache
                .resolve_candidates("127.0.0.1:8080", &strict)
                .await
                .is_err()
        );
        cache.invalidate(key);
        assert!(cache.entries.lock().expect("cache").by_name.is_empty());
    }

    #[test]
    fn cache_stops_at_capacity_and_reuses_expired_entries() {
        let mut cache = ValidatedDnsCache::new(Duration::from_secs(60));
        let one = DnsCandidates::One(SocketAddr::from(([127, 0, 0, 1], 80)));
        for i in 0..=DNS_CACHE_CAPACITY {
            cache.remember(&i.to_string(), &one);
        }
        {
            let entries = &cache.entries.lock().expect("entries").by_name;
            assert_eq!(entries.len(), DNS_CACHE_CAPACITY);
            assert!(!entries.contains_key(&DNS_CACHE_CAPACITY.to_string()));
        }
        cache.ttl = Duration::ZERO;
        std::thread::sleep(Duration::from_millis(2));
        cache.remember("new", &one);
        let entries = &cache.entries.lock().expect("entries").by_name;
        assert_eq!(entries.len(), 1);
        assert!(entries.contains_key("new"));
        assert!(!entries.contains_key("1"));
    }
}
