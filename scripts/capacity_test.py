#!/usr/bin/env python3
"""Linux H1 keep-alive density, worker scaling and scheduled request latency.

Exercises a private loopback fixed response. Compares the server process only,
not socket kernel memory or the client. No privilege or sysctl changes.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import resource
import socket
import subprocess
import tempfile
import threading
import time

from soak_test import pick_free_tcp_port

REQUEST = b"GET /probe HTTP/1.1\r\nHost: bench.local\r\n\r\n"


def roundtrip(conn):
    conn.sendall(REQUEST)
    reply = b""
    while b"\r\n\r\n" not in reply:
        chunk = conn.recv(4096)
        if not chunk or len(reply) + len(chunk) > 4096:
            raise RuntimeError(f"incomplete or oversized response {reply[:64]!r}")
        reply += chunk
    head, body = reply.split(b"\r\n\r\n", 1)
    fields = head.lower().split(b"\r\n")
    if fields[0] != b"http/1.1 200 ok" or b"content-length: 2" not in fields:
        raise RuntimeError(f"unexpected reply {reply[:256]!r}")
    while len(body) < 2:
        chunk = conn.recv(4096)
        if not chunk:
            raise RuntimeError("short body")
        body += chunk
    if body != b"ok":
        raise RuntimeError("incorrect response body")


def sample(pid):
    proc = Path("/proc") / str(pid)
    mem = {}
    for line in (proc / "smaps_rollup").read_text().splitlines():
        key, _, val = line.partition(":")
        if key in ("Rss", "Anonymous"):
            mem[key] = int(val.split()[0])
    return {"rss_kib": mem["Rss"], "anon_kib": mem["Anonymous"],
            "fds": len(list((proc / "fd").iterdir()))}


def paced(conns, count, rps):
    # Each sender owns one socket. Count lateness from the scheduled arrival,
    # including time spent waiting for a previous response from that sender.
    barrier = threading.Barrier(len(conns) + 1, timeout=10)
    start = 0

    def sender(index, conn):
        barrier.wait()
        times = []
        for seq in range(index, count, len(conns)):
            target = start + seq * 1_000_000_000 // rps
            remaining = target - time.monotonic_ns()
            if remaining > 0:
                time.sleep(remaining / 1e9)
            roundtrip(conn)
            times.append((time.monotonic_ns() - target + 999) // 1000)
        return times

    with concurrent.futures.ThreadPoolExecutor(len(conns)) as pool:
        jobs = [pool.submit(sender, i, sock) for i, sock in enumerate(conns)]
        start = time.monotonic_ns() + 50_000_000
        barrier.wait()
        times = [t for task in jobs for t in task.result()]
    elapsed = (time.monotonic_ns() - start) / 1e9
    if len(times) != count:
        raise RuntimeError("incomplete load")
    times.sort()
    return {"requests": count, "target_rps": rps, "achieved_rps": round(count / elapsed, 2),
            "latency_us": {label: times[(q * count - 1) // 10000] for label, q in
                           [("p50", 5000), ("p99", 9900), ("p99.9", 9990),
                            ("p99.99", 9999), ("max", 10000)]}}


def trial(opts, workers, tmp):
    port = pick_free_tcp_port()
    cpus = sorted(os.sched_getaffinity(0))[:workers]
    if len(cpus) != workers:
        raise ValueError(f"requested {workers} CPUs, only {len(cpus)} available")
    cfg = tmp / "capacity.toml"
    cfg.write_text(f"""
[limits]
max_connections = {opts.connections + 8}
header_read_timeout_ms = 3600000
idle_timeout_ms = 3600000

[[listeners]]
id = "capacity"
bind = "127.0.0.1:{port}"
protocol = "http"

[[routes]]
listener = "capacity"
host = "bench.local"
path_exact = "/probe"
[routes.action]
type = "fixed_response"
status = 200
body = "ok"
content_type = "text/plain"
""", encoding="utf-8")
    server = subprocess.Popen(
        ["taskset", "--cpu-list", ",".join(map(str, cpus)), opts.gateaegis_bin,
         "run", "--config", str(cfg)], cwd=tmp, stdout=subprocess.DEVNULL,
        env=dict(os.environ, TOKIO_WORKER_THREADS=str(workers)))
    conns = []
    try:
        until = time.monotonic() + 15
        while True:
            if server.poll() is not None:
                raise RuntimeError(f"startup failed ({server.returncode})")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as ready:
                    roundtrip(ready)
                break
            except ConnectionRefusedError:
                if time.monotonic() > until:
                    raise
                time.sleep(0.05)
        time.sleep(0.1)
        before = sample(server.pid)
        started = time.monotonic()
        for i in range(opts.connections):
            # Spread source ports over loopback IPs without altering host settings.
            conn = socket.socket()
            conns.append(conn)
            conn.settimeout(5)
            if opts.connections > 16000:
                conn.bind((f"127.0.{1 + (i // 250) % 250}.{1 + i % 250}", 0))
            conn.connect(("127.0.0.1", port))
            roundtrip(conn)
        idle = sample(server.pid)
        if idle["fds"] < before["fds"] + opts.connections:
            raise RuntimeError("not all connections survived setup")
        if (time.monotonic() - started) * 2 + opts.samples / opts.rps > 3400:
            raise RuntimeError("insufficient idle time budget for load and revalidation")
        n = min(opts.active, opts.connections)
        perf = paced(conns[:n], opts.samples, opts.rps)
        for conn in conns:
            roundtrip(conn)
        after = sample(server.pid)
        for conn in conns:
            conn.close()
        deadline = time.monotonic() + 10
        while (settled := sample(server.pid))["fds"] > before["fds"] and time.monotonic() < deadline:
            time.sleep(0.1)
        if settled["fds"] > before["fds"]:
            raise RuntimeError(f"FDs did not settle: {before} -> {settled}")
        server.terminate()
        if server.wait(timeout=15) != 0:
            raise RuntimeError("unclean shutdown")
        return {"workers": workers, "cpus": cpus, "connections": len(conns), "active": n,
                "before": before, "idle": idle, "after": after, "settled": settled,
                "anon_bytes_per_connection": round(
                    1024 * (idle["anon_kib"] - before["anon_kib"]) / len(conns), 1),
                **perf}
    finally:
        for conn in conns:
            conn.close()
        if server.poll() is None:
            server.kill()
            server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateaegis-bin", type=Path, required=True)
    parser.add_argument("--workers", type=int, nargs="+", default=[1, 2, 4])
    parser.add_argument("--connections", type=int, default=512)
    parser.add_argument("--active", type=int, default=32, help="Concurrent request senders (1-256)")
    parser.add_argument("--rps", type=int, default=2000)
    parser.add_argument("--samples", type=int, default=20000)
    parser.add_argument("--max-p999-us", type=int)
    parser.add_argument("--max-anon-bytes", type=int)
    opts = parser.parse_args()
    opts.gateaegis_bin = opts.gateaegis_bin.resolve(strict=True)
    if min(*opts.workers, opts.connections, opts.rps, opts.samples) <= 0 or opts.samples > 1_000_000:
        parser.error("positive values and at most 1,000,000 samples required")
    if not 1 <= opts.active <= 256:
        parser.error("use 1-256 active senders")
    if opts.samples / opts.rps > 480:
        parser.error("scheduled load must fit the connection idle timeout (480s max)")
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < opts.connections + 64:
        parser.error("raise the shell's ulimit -n or reduce --connections")
    digest = hashlib.sha256(opts.gateaegis_bin.read_bytes()).hexdigest()
    failed = False
    with tempfile.TemporaryDirectory(prefix="gateaegis-capacity-") as d:
        for workers in opts.workers:
            row = trial(opts, workers, Path(d))
            print(json.dumps({"sha256": digest, **row}), flush=True)
            failed |= (opts.max_p999_us is not None and row["latency_us"]["p99.9"] > opts.max_p999_us)
            failed |= (opts.max_anon_bytes is not None and row["anon_bytes_per_connection"] > opts.max_anon_bytes)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
