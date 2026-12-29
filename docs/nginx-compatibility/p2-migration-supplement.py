#!/usr/bin/env python3
"""Check P2 geo, map and sub_filter independently of the original 56 cases."""

import argparse
from contextlib import closing
from dataclasses import dataclass
import hashlib
import http.client
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

from compare_p2 import Case, nginx_input, observe, run


@dataclass(frozen=True)
class Probe:
    target: str
    expected: str
    regex: bool = False
    marker: str = "before"


SAMPLE = "before and before\n"
DATE = r"[A-Za-z]+, \d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2} GMT"
GEO = "{ default unknown; 127.0.0.0/8 local; 192.0.2.0/24 example; }"
TEMP_DIRECTIVES = "".join(
    f"    {kind}_temp_path temp/{kind};\n"
    for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
)
FILTER = "sub_filter {} {};\nsub_filter_once off;\nsub_filter_types text/plain;"


def replace_with(value):
    return FILTER.format("'before'", f"'{value}'")


def with_table(directive, variable, manual=()):
    return Case("http-handler", f"{directive}\n---\n{replace_with(variable)}", manual)


def body_for(value):
    return f"{value} and {value}\n"


GEO_PROBES = ["/probe.txt?addr=192.0.2.8", "/probe.txt?addr=127.0.0.1", "/probe.txt"]
FIXTURES = {
    "geo-peer-control": (
        with_table(f"geo $p2_zone {GEO}", "$p2_zone"),
        [Probe(path, body_for("local")) for path in GEO_PROBES],
    ),
    "geo-explicit-arg": (
        with_table(f"geo $arg_addr $p2_zone {GEO}", "$p2_zone", ("geo",)),
        [Probe(path, body_for(value)) for path, value in zip(GEO_PROBES, ("example", "local", "unknown"), strict=True)],
    ),
    "map-supported-control": (
        with_table('map $uri $p2_map { /probe.txt "$host-hit"; default "$host-default"; }', "$p2_map"),
        [Probe("/probe.txt", body_for("special.test-hit")), Probe("/default.txt", body_for("special.test-default"))],
    ),
    "map-ssi-input": (
        with_table("map $date_local $p2_map { ~^[A-Za-z] input-matched; default fallback; }", "$p2_map", ("map",)),
        [Probe("/probe.txt", body_for("input-matched"))],
    ),
    "map-ssi-entry": (
        with_table("map $uri $p2_map { /probe.txt $date_gmt; default fallback; }", "$p2_map", ("map",)),
        [Probe("/probe.txt", body_for(DATE), regex=True), Probe("/default.txt", body_for("fallback"))],
    ),
    "map-ssi-default": (
        with_table("map $uri $p2_map { /probe.txt explicit; default $date_gmt; }", "$p2_map", ("map",)),
        [Probe("/probe.txt", body_for("explicit")), Probe("/default.txt", body_for(DATE), regex=True)],
    ),
    "sub-literal-control": (
        Case("location", replace_with("fixed")), [Probe("/probe.txt", body_for("fixed"))],
    ),
    "sub-supported-replacement": (
        Case("location", replace_with("${host}/ok")), [Probe("/probe.txt", body_for("special.test/ok"))],
    ),
    "sub-dynamic-search": (
        Case("location", FILTER.format("'$http_x_marker'", "'found'"), ("sub_filter",)),
        [Probe("/probe.txt", body_for("found"))],
    ),
    "sub-ssi-replacement": (
        Case("location", replace_with("$date_gmt"), ("sub_filter",)), [Probe("/probe.txt", body_for(DATE), regex=True)],
    ),
}

RELATED_FIXTURES = {
    "ordered-map-chain": (
        with_table(
            'map "${alpha}-${uri}" $result { "special.test-local-/probe.txt" "hit-${area}"; default "fallback-${alpha}"; }\n'
            'map $host $alpha { default "${host}-${area}"; }\n'
            f"geo $remote_addr $area {GEO}\n"
            "split_clients $host $bucket { * stable; }",
            "${result}/$bucket/${http_x_marker}",
        ),
        [Probe("/probe.txt", body_for("hit-local/stable/before")),
         Probe("/default.txt", body_for("fallback-special.test-local/stable/before"))],
    ),
    "known-request-variables": (
        Case("location", replace_with("${http_host}|${remote_addr}|${query_string}|${http_x_marker}")),
        [Probe("/probe.txt?key=value", body_for("special.test|127.0.0.1|key=value|before"))],
    ),
    "reverse-map-order": (
        with_table(
            "map $host $zeta { default available; } map ${zeta} $alpha { available used; default fallback; }",
            "$alpha", ("map",),
        ),
        [Probe("/probe.txt", body_for("used"))],
    ),
    "map-before-split": (
        with_table(
            "split_clients $host $bucket { * stable; }\nmap $bucket $result { stable used; default fallback; }",
            "$result", ("map",),
        ),
        [Probe("/probe.txt", body_for("used"))],
    ),
    "map-numeric-capture": (
        with_table("map $host $result { '~^(.+)$' '$1-tail'; default fallback; }", "$result", ("map",)),
        [Probe("/probe.txt", body_for("special.test-tail"))],
    ),
    "sub-args-alias": (
        Case("location", replace_with("${is_args}${args}"), ("sub_filter",)),
        [Probe("/probe.txt?key=value", body_for("?key=value"))],
    ),
}

SEMANTICS_FIXTURES = {
    "sub-explicit-types": (
        Case("location", replace_with("filtered")),
        [Probe("/probe.html", body_for("filtered")), Probe("/probe.txt", body_for("filtered"))],
    ),
    "map-literal-case": (
        with_table("map $http_x_marker $result { before matched; default other; }", "$result"),
        [Probe("/probe.txt", body_for("matched"), marker="BeFoRe"),
         Probe("/probe.txt", body_for("matched"))],
    ),
    "map-match-priority": (
        with_table("map $http_x_marker $result { ~^before first; before exact; ~before later; default other; }", "$result"),
        [Probe("/probe.txt", body_for("exact")),
         Probe("/probe.txt", body_for("first"), marker="before-and-after")],
    ),
    "map-hostnames": (
        with_table("map $http_x_marker $result { hostnames; *.example.test wide; .nested.example.test narrow; default other; }", "$result"),
        [Probe("/probe.txt", body_for("narrow"), marker="nested.example.test"),
         Probe("/probe.txt", body_for("narrow"), marker="deep.nested.example.test"),
         Probe("/probe.txt", body_for("wide"), marker="other.example.test")],
    ),
    "map-volatile-diagnostic": (
        with_table("map $uri $result { volatile; /probe.txt matched; default other; }", "$result", ("map",)),
        [Probe("/probe.txt", body_for("matched")), Probe("/default.txt", body_for("other"))],
    ),
    "geo-volatile-diagnostic": (
        with_table("geo $area { volatile; default other; 127.0.0.0/8 local; }", "$area", ("geo",)),
        [Probe("/probe.txt", body_for("local"))],
    ),
}

EDGE_FIXTURES = {
    "map-hostnames-after-entry": (
        with_table("map $http_x_marker $result { .example.test early; hostnames; *.nested.example.test later; default other; }", "$result"),
        [Probe("/probe.txt", body_for("other"), marker="example.test"),
         Probe("/probe.txt", body_for("later"), marker="a.nested.example.test"),
         Probe("/probe.txt", body_for("early"), marker=".example.test"),
         Probe("/probe.txt", body_for("early"), marker=".example.test."),
         Probe("/probe.txt", body_for("other"), marker=".example.test.."),
         Probe("/probe.txt", body_for("other"), marker="example.test."),
         Probe("/probe.txt", body_for("later"), marker="a.nested.example.test."),
         Probe("/probe.txt", body_for("other"), marker="a.nested.example.test..")],
    ),
}


def fresh_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def bodies(directory):
    for name in ("probe.txt", "default.txt", "probe.html"):
        (directory / "html" / name).write_bytes(SAMPLE.encode("ascii"))


def fetch(port, probe):
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as client:
        client.request("GET", probe.target, headers={"Host": "special.test", "X-Marker": probe.marker})
        response = client.getresponse()
        body = response.read(1024).decode("utf-8", errors="replace")
        matches = re.fullmatch(probe.expected, body) is not None if probe.regex else probe.expected == body
        return {"target": probe.target, "x_marker": probe.marker, "status": response.status, "body": body,
                "content_type": response.getheader("Content-Type"), "expected_body": probe.expected,
                "expected_is_regex": probe.regex, "matches_expected": response.status == 200 and matches}


def responses(command, directory, port, probes):
    with (directory / "server.log").open("wb") as log:
        process = subprocess.Popen(command, cwd=directory, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        return [fetch(port, probe) for probe in probes]
                except OSError:
                    time.sleep(0.05)
            raise RuntimeError("loopback server did not become ready")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def nginx_case(cli, directory, source, port, probes, mixed):
    (directory / "html").mkdir()
    (directory / "temp").mkdir()
    bodies(directory)
    scoped = "pid nginx.pid;\nlock_file nginx.lock;\nerror_log stderr;\n"
    scoped += source.replace("http {\n", "http {\n    access_log off;\n" + TEMP_DIRECTIVES, 1)
    (directory / "nginx.conf").write_text(scoped, encoding="utf-8")
    command = [cli, "-p", str(directory), "-e", "stderr", "-c", "nginx.conf", "-g", "daemon off; master_process off;"]
    syntax = run(cli, directory, *command[1:], "-t")
    syntax["stderr"] = syntax["stderr"].replace(str(directory), "<case>")
    result = {"syntax": syntax, "responses": None}
    if syntax["exit"] == 0 and not mixed:
        result["responses"] = responses(command, directory, port, probes)
    return result


def gate_case(cli, directory, source, port, probes, case, mixed, key):
    record = observe(cli, directory, source, case, mixed, key)
    record["gateaegis_responses"] = None
    if record["strict_observed"] == "accepted" and not mixed:
        bodies(directory)
        command = [cli, "run", "--config", "new.toml"]
        record["gateaegis_responses"] = responses(command, directory, port, probes)
        if not case.manual and not all(row["matches_expected"] for row in record["gateaegis_responses"]):
            record["failures"].append("accepted control failed its response contract")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    engine = parser.add_mutually_exclusive_group(required=True)
    engine.add_argument("--nginx", type=Path)
    engine.add_argument("--gateaegis", type=Path)
    fixtures = FIXTURES | RELATED_FIXTURES | SEMANTICS_FIXTURES | EDGE_FIXTURES
    parser.add_argument("--case", choices=fixtures, action="append")
    suite = parser.add_mutually_exclusive_group()
    suite.add_argument("--related", dest="suite", action="store_const", const=RELATED_FIXTURES,
                       help="run additional ordering and variable controls")
    suite.add_argument("--semantics", dest="suite", action="store_const", const=SEMANTICS_FIXTURES,
                       help="observe MIME, map matching, and volatile diagnostics")
    parser.set_defaults(suite=FIXTURES)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cli = (args.nginx or args.gateaegis).resolve(strict=True)
    records, failures = {}, []
    with tempfile.TemporaryDirectory(prefix="p2-supplement-", dir=args.work_dir) as tmp:
        for name in args.case or args.suite:
            case, probes = fixtures[name]
            for mixed in (False, True):
                key = f"{name}/{'mixed' if mixed else 'single'}"
                directory = Path(tmp) / key
                directory.mkdir(parents=True)
                port, control_port = fresh_port(), fresh_port()
                while control_port == port:
                    control_port = fresh_port()
                source = nginx_input(case, mixed).replace(":18180;", f":{port};").replace(":18181;", f":{control_port};")
                if args.nginx:
                    record = nginx_case(cli, directory, source, port, probes, mixed)
                    failed = record["syntax"]["exit"] != 0 or any(not row["matches_expected"] for row in (record["responses"] or []))
                else:
                    record = gate_case(cli, directory, source, port, probes, case, mixed, key)
                    failed = bool(record["failures"])
                records[key] = {"source": source, **record}
                if failed:
                    failures.append(key)
    with cli.open("rb") as executable:
        fingerprint = hashlib.file_digest(executable, "sha256").hexdigest()
    data = {"engine": "nginx" if args.nginx else "gateaegis", "sha256": fingerprint,
            "version": run(cli, args.work_dir, "-v" if args.nginx else "--version"),
            "failures": failures, "cases": records}
    args.output.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
