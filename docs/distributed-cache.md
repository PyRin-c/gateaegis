# Distributed cache

All three settings are optional. Extend an existing HTTP proxy route and its named cache.
Define the `shield` upstream as a trusted reverse proxy for the same public origin.
Configure its own cache and upstream separately and keep the forwarding graph acyclic.

```toml
[caches.edge]
collapsed_forwarding = true
origin_shield_upstream = "shield"
distributed_purge_dir = "/srv/gateaegis/purges"

[[routes]]
listener = "edge"
host = "example.org"
path_prefix = "/"
cache_rules = { streaming_fill = true }
action = { type = "proxy", upstream = "origin", cache = "edge" }
```

## Streaming fill

Eligible followers receive `X-Cache: FILL` while the leader is still receiving the
body. They must match the upstream scope, primary key, normalized encoding and Vary
variant, with matching local purge epoch and no conflicting invalidation in local or
external invalidation history. Unrelated tags, keys, prefixes, and same-Vary
sibling-variant negative responses preserve sharing when the negative response carries
a matching finite Vary definition and the relevant history is intact; Vary changes,
`Vary: *`, matching invalidations, and truncated histories conservatively block
sharing. Sharing requires a fresh cacheable 200 GET with a single Content-Length from
2 bytes to the smaller of 1 MiB and the object limit.
Authenticated requests, cookies, ranges and conditional followers are excluded.
Unknown lengths and unavailable fill slots retain completion-based coalescing.
Each cache admits 32 concurrent prefix buffers and 64 readers per buffer.
A reader has a separate bounded pipe. The final byte is released only after a
clean end of stream. A short or excessive body, unexpected trailers or an
interrupted leader abort the fill.

## Shield and invalidation

For HTTP proxy routes the shield handles eligible misses and revalidation.
Unsafe methods, authorization, cookies, pass-through ranges and explicit bypasses
go directly to the configured origin. On routes configured with `slice_size`,
public cookie-free requests (including byte-range seeks) are decomposed into
fixed-size aligned internal slice fetches that remain eligible for the shield,
while authenticated or cookie-carrying requests still bypass slicing directly to
the origin. Scope includes both upstream fingerprints. A shield must enforce the
same content policy and must also receive invalidations.

Use an existing, private, absolute directory with coherent cross-node file locks
and atomic rename. Share the cache ID and purge directory, keeping each node's
L2 data local. Coordination heads are strictly scoped per cache ID; if you migrate a route
between cache IDs or between uncached and cached handling, pause writes or drain
nodes, flush the affected cache IDs, and cut over together rather than running
mixed cache IDs or mixed uncached/cached routes for the same endpoint. Explicit admin purges (`Exact`, `Prefix`, or `Tag`)
publish the specified target verbatim in the single-operation wire format, capped
at 64 KiB of JSON (larger admin requests are rejected). Automatic invalidations
after unsafe methods publish batched operations; when a serialized batch exceeds
64 KiB, it falls back to a compact shared origin-boundary prefix (covering both
standard `/` and custom `|` key scopes whenever mixed boundaries or receiver-side
route/`try_files` checks are present), or to a full cache flush for that cache ID
when no shared origin boundary exists or the fallback still exceeds 64 KiB (which
may evict unrelated keys in the same cache ID). Nodes poll before lookup.
Unrecoverable generation gaps flush the whole local cache; a contiguous
2-generation cumulative follow-up covering the immediately preceding generation
(such as a `response_filter` adding a target after upstream commit, or two
adjacent drift-check-only notifications), or a contiguous multi-generation run
of drift-check-only notifications recorded in the optional drift-history
extension (each tagged with its most recent generation so already-consumed
operations are not replayed), is verified by a SHA-256 integrity digest and
replayed directly without a full flush. When only accumulated drift history or
cumulative drift metadata causes a record to exceed 64 KiB, that optional
history is shed first so the current generation's exact operations remain intact
whenever they fit within 64 KiB. A successful
API response acknowledges publication and local processing only. Requests already
in progress can finish. Reads bypass cache on coordination errors. Retry
unsuccessful purges and monitor logs for automatic invalidation failures after
unsafe methods.

The shared filesystem adds a read to each eligible request. Measure its latency
and availability before deployment. The head may contain sensitive query data.
Restrict read and write access to trusted operators. To reset a head, drain every
node and discard all corresponding local caches first.

When upgrading or rolling back between builds that support the optional
multi-generation drift-history extension and earlier builds that only understand
the 2-generation cumulative contract, the shared head preserves the strict
2-generation `covers_from_generation` / `cumulative_ops` schema so older nodes
continue reading, polling, and publishing (including automatic and admin purges)
without error; older readers ignore unknown extension fields and fall back to a
bounded full cache flush across gaps of 3 or more generations.

When upgrading a cluster on non-default listener ports from an older build that
keyed omitted-port `Host` headers by the listener socket port instead of the
scheme default port, automatic invalidations from new writers include a
conservative full-flush fallback in the legacy head fields so older readers
never retain stale entries, while explicit admin purges preserve their specified
target verbatim. Because an older writer still publishes listener-port keys that
do not match newer canonical default-port keys, avoid mixed-version writers on
non-default ports with omitted `Host` ports by draining nodes, clearing local
and external caches, and cutting over to the new binary together.
