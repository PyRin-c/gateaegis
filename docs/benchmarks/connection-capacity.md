# Connection capacity and stability

Run on Linux with Python 3, taskset, OpenSSL (soak) and access to the
child process under /proc. Allow at least 100064 file descriptors per process
and several GiB free for the largest run. Reduce connections on small hosts.
The client uses multiple 127/8 source addresses. No sysctl changes are made.

```sh
cargo build --release --locked -p gateaegis
bin=target/release/gateaegis
python3 scripts/capacity_test.py --gateaegis-bin "$bin" --workers 1 2 4 --connections 2048
python3 scripts/capacity_test.py --gateaegis-bin "$bin" --workers 4 --connections 100000 --active 8
python3 scripts/soak_test.py --gateaegis-bin "$bin" --workers 4 --duration 65 --output-json soak.json
```

The capacity test checks the status and payload on each H1 keep-alive socket
before and after scheduled requests. Latency starts at the planned send time
and includes client scheduling delay. Each JSON line identifies the executable,
affinity, anonymous memory delta at idle, RSS, FD counts, observed rate and
latency in microseconds. Use `--max-p999-us` and `--max-anon-bytes` for local
budgets. CI uses a small integrity and FD recovery check. For a 24 h soak set
`--duration 86400` and monitor the per-worker stalls and post-warmup growth.

## Local measurement

WSL2, four vCPUs, loopback, fixed two-byte response, 100,000 connections,
eight active senders, 20,000 samples at 2,000/s. One paired run.

| Build | Anonymous bytes per idle connection | p50 µs | p99 µs | p99.9 µs | p99.99 µs | FDs before / idle / settled |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 61206a2 | 29,331.5 | 157 | 480 | 3,270 | 5,438 | 10 / 100,010 / 10 |
| Idle connection optimizations | 20,440.1 | 166 | 426 | 715 | 1,526 | 10 / 100,010 / 10 |

Server anonymous memory per idle connection fell by 30.3%. Kernel socket and
client allocations are excluded. RSS remained elevated after close. With
2,048 connections and 32 active senders p99.9 was 2,032 / 9,696 / 2,945 µs
for one / two / four workers. Tail times varied between trials. A 65 s mixed
soak completed 316,439 operations with zero errors, six reload attempts, six
entries purged, no stalls, +400 KiB RSS and a change of −5 FDs.

A subsequent 900 s mixed run completed 4,607,737 operations with zero
errors or stalls, 29 reload attempts and 29 entries purged. RSS increased by 1,136 KiB
and the final file descriptor count was six below its initial value.

Repeat with isolated hosts, representative upstreams, protocol mixes and a
long soak before sizing a deployment. These short tests establish neither
a latency guarantee nor sustained multicore scaling. High percentiles need
larger samples, especially p99.99 (two requests in the last 0.01% here).
