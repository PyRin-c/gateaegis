#!/usr/bin/env python3
"""Trace the rehearsal's client socket ownership in a separate process."""

from collections import Counter
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import threading


def sockets(process, port):
    proc = Path(f"/proc/{process.pid}")
    with os.scandir(proc / "fd") as entries:
        fds = list(entries)
    inodes = set()
    for fd in fds:
        try:
            target = os.readlink(fd.path)
        except FileNotFoundError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    clients = {}
    for line in (proc / "net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[9] in inodes and int(fields[1].split(":")[1], 16) == port and fields[3] != "0A":
            clients[int(fields[2].split(":")[1], 16)] = fields[3]
    return len(fds), clients, inodes


def focused(rehearsal, observe, gateaegis):
    names = ["health.test"]
    with tempfile.TemporaryDirectory(prefix="ga-fd-focus-") as work:
        cwd = Path(work)
        pki = rehearsal.create_test_pki(cwd, names)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = f'''[[listeners]]
id = "health"
bind = "127.0.0.1:{port}"
protocol = "http"

[[routes]]
listener = "health"
host = "health.test"
path_exact = "/healthz"
action = {{ type = "fixed_response", status = 200, body = "ok", content_type = "text/plain" }}
'''
        (cwd / "site.toml").write_text(rehearsal.gateaegis_tls_config(config, names))
        edge = rehearsal.Edge(port, rehearsal.client_tls(pki))
        with rehearsal.child([gateaegis, "run", "--config", "site.toml"], cwd, cwd / "gate.log", signal.SIGTERM) as process:
            rehearsal.eventually(lambda: edge.fetch("health.test", "/healthz")[2] == b"ok", "focus startup failed")
            rows = []
            for _ in range(40):
                rehearsal.require(edge.fetch("health.test", "/healthz")[2] == b"ok", "single request failed")
                rows.append(observe(process, edge))
    result = {"attempts": len(rows), "observed_totals": Counter(f'{r["before"]}/{r["held"]}/{r["settled"]}' for r in rows),
              "all_12_established": all(row["held_established"] == 12 for row in rows)}
    if "reused" in rows[0]:
        overlaps = [row for row in rows if row["prior_socket_fds_disappeared"] or not row["original_count_gate_passed"]]
        result.update(all_12_reused=all(row["reused"] == 12 for row in rows),
                      overlaps=overlaps)
    print(json.dumps(result, indent=2))
    return 0


def main():
    source, mode, *args = sys.argv[1:]
    spec = importlib.util.spec_from_file_location("rehearsal", source)
    rehearsal = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = rehearsal
    spec.loader.exec_module(rehearsal)
    request = rehearsal.Edge.request
    recovery = rehearsal.fd_recovery
    connect = rehearsal.http.client.HTTPConnection.connect
    recent_single = {}
    local = threading.local()

    def observe_connect(connection):
        connect(connection)
        local.peer_port = connection.sock.getsockname()[1]

    def observe_request(edge, *args, **kwargs):
        local.peer_port = None
        connection, response = request(edge, *args, **kwargs)
        if not kwargs.get("keep_alive") and local.peer_port is not None:
            recent_single[edge.port] = local.peer_port
        return connection, response

    def observe_recovery(process, edge, count=12):
        with ExitStack() as opened:
            if mode == "control":
                extra, response = request(edge, "health.test", "/healthz", keep_alive=True)
                opened.callback(extra.close)
                rehearsal.require(response.status == 200 and response.read(), "overlap control request failed")
            before, previous, prior_inodes = sockets(process, edge.port)
            if mode == "control":
                extra.close()
            held = []
            for _ in range(count):
                connection, response = request(edge, "health.test", "/healthz", keep_alive=True)
                opened.callback(connection.close)
                rehearsal.require(response.status == 200 and response.read() and connection.sock is not None,
                                  "keep-alive setup failed")
                held.append((connection, connection.sock))
            total, active, held_inodes = sockets(process, edge.port)
            peers = {sock.getsockname()[1] for _, sock in held}
            established = sum(active.get(peer) == "01" for peer in peers)
            rehearsal.require(len(peers) == count and established == count, "server does not own all 12 established clients")
            for connection, original in held:
                connection.request("GET", "/healthz", headers={"Host": "health.test"})
                response = connection.getresponse()
                rehearsal.require(response.status == 200 and response.read() and connection.sock is original,
                                  "keep-alive peer could not be reused on the original socket")

        def released():
            current, remaining, _ = sockets(process, edge.port)
            if not peers.intersection(remaining) and current <= before:
                return (current,)

        after, = rehearsal.eventually(released, "held client sockets did not drain to the previous FD range")
        single = recent_single.get(edge.port)
        return {"before": before, "held": total, "settled": after, "held_established": established,
                "reused": len(held), "before_edge_tcp": len(previous), "prior_tcp_disappeared": len(previous.keys() - active.keys()),
                "prior_socket_fds_disappeared": len(prior_inodes - held_inodes),
                "last_single_at_baseline": previous.get(single), "last_single_at_hold": active.get(single),
                "original_count_gate_passed": total >= before + count}

    rehearsal.http.client.HTTPConnection.connect = observe_connect
    rehearsal.Edge.request = observe_request
    rehearsal.fd_recovery = observe_recovery
    if mode == "focused":
        return focused(rehearsal, observe_recovery, args[0])
    if mode == "focused-recovery":
        return focused(rehearsal, recovery, args[0])
    sys.argv = [source, *args]
    return rehearsal.main()


if __name__ == "__main__":
    raise SystemExit(main())
