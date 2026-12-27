# PL-16 distributed cache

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
body. They must match the upstream scope, primary key, normalized encoding, Vary
variant and purge epochs. Sharing requires a fresh cacheable 200 GET with a
single Content-Length from 2 bytes to the smaller of 1 MiB and the object limit.
Authenticated requests, cookies, ranges and conditional followers are excluded.
Unknown lengths and unavailable fill slots retain completion-based coalescing.
Each cache admits 32 concurrent prefix buffers and 64 readers per buffer.
A reader has a separate bounded pipe. The final byte is released only after a
clean end of stream. A short or excessive body, unexpected trailers or an
interrupted leader abort the fill.

## Shield and invalidation

For HTTP proxy routes the shield handles eligible misses and revalidation.
Unsafe methods, authorization, cookies, ranges and explicit bypasses go directly
to the configured origin. Scope includes both upstream fingerprints. A shield
must enforce the same content policy and must also receive invalidations.

Use an existing, private, absolute directory with coherent cross-node file locks
and atomic rename. Share the cache ID and purge directory, keeping each node's
L2 data local. The admin purge operation publishes the latest exact, prefix or
tag event, capped at 64 KiB of JSON. Nodes poll before lookup. Skipped generations
flush the whole local cache. A successful API response acknowledges publication
and local processing only. Requests already in progress can finish. Reads bypass
cache on coordination errors. Retry unsuccessful purges and monitor logs for
automatic invalidation failures after unsafe methods.

The shared filesystem adds a read to each eligible request. Measure its latency
and availability before deployment. The head may contain sensitive query data.
Restrict read and write access to trusted operators. To reset a head, drain every
node and discard all corresponding local caches first.
