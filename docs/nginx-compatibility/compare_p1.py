"""P1 acceptance evidence for supplied Linux nginx and GateAegis binaries."""

import argparse
import csv
from collections import Counter
from email.utils import formatdate
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from compare import IP, available_port, fetch, serve
from compare_p0 import files, nginx_args, running, wrapped
from compare_p1_transport import OriginServer, lifecycle, upload


KIB = 1024
MIB = KIB * KIB
FILE = b"0123456789"
FIXED_MTIME = 946771200
STRICT_APPROVED = {
    "static-types": {"types", "default_type"},
    "explicit-compression": {"gzip_static", "gzip_vary"},
    "explicit-global-limit": {"client_max_body_size"},
    "layered-limit": {"client_max_body_size"},
    "transport": {"client_body_timeout", "send_timeout", "client_max_body_size", "proxy_read_timeout",
                  "proxy_send_timeout", "proxy_request_buffering", "proxy_buffering"},
}


def run(argv, cwd, timeout=30):
    result = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return {"exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def response(port, path, method="GET", body=None, headers=None):
    status, hdr, raw = fetch(port, path, method, data=body, **(headers or {}))
    decoded = gzip.decompress(raw) if status == 200 and hdr.get("content-encoding") == "gzip" and method != "HEAD" else raw
    return {"status": status, "representation": hdr.get("content-encoding", "identity"),
            "body": decoded.decode(errors="backslashreplace"), "body_bytes": len(raw),
            **{name: hdr.get(name) for name in ("etag", "last-modified", "content-length",
                                               "content-range", "content-type", "vary", "allow", "location")}}


def static_probes(port):
    initial = response(port, "/sample.txt")
    strong = initial["etag"]
    if not strong or strong.startswith("W/"):
        raise RuntimeError(f"fixture needs a strong ETag: {initial}")
    weak = f"W/{strong}"
    before, equal, after = (formatdate(FIXED_MTIME + n, usegmt=True) for n in (-86400, 0, 86400))
    rows = {}

    def case(name, path, *, method="GET", headers=None, fields=("status",), contract=None, intentional=False, body=None):
        rows[name] = {"request": {"method": method, "path": path, "headers": headers or {}},
                      "observed": response(port, path, method, body, headers), "fields": fields,
                      "contract": contract or {}, "intentional": intentional}

    case("ordinary", "/sample.txt", fields=("status", "body"), contract={"status": 200, "body": FILE.decode()})
    cases = [
        ("match-strong", {"If-Match": strong}, 200),
        ("match-weak", {"If-Match": weak}, 412),
        ("match-list", {"If-Match": f'"other", {strong}'}, 200),
        ("match-list-weak-only", {"If-Match": f'"other", {weak}'}, 412),
        ("match-list-quoted-comma", {"If-Match": f'"a,b", {strong}'}, 200),
        ("match-wildcard", {"If-Match": "*"}, 200),
        ("match-wrong", {"If-Match": '"other"'}, 412),
        ("ius-before", {"If-Unmodified-Since": before}, 412),
        ("ius-equal", {"If-Unmodified-Since": equal}, 200),
        ("ius-after", {"If-Unmodified-Since": after}, 200),
        ("ius-invalid", {"If-Unmodified-Since": "not-a-date"}, 200),
        ("match-before-ius", {"If-Match": strong, "If-Unmodified-Since": before}, 200),
        ("failed-match-before-inm", {"If-Match": '"other"', "If-None-Match": strong}, 412),
        ("failed-ius-before-inm", {"If-Unmodified-Since": before, "If-None-Match": strong}, 412),
        ("inm-weak", {"If-None-Match": weak}, 304),
        ("inm-before-ims", {"If-None-Match": '"other"', "If-Modified-Since": after}, 200),
        ("ims-before", {"If-Modified-Since": before}, 200),
        ("ims-equal", {"If-Modified-Since": equal}, 304),
        # RFC 9110 §13.1.3 describes exact-date validators as a deployed policy.
        ("ims-after", {"If-Modified-Since": after}, [200, 304]),
        ("ims-invalid", {"If-Modified-Since": "not-a-date"}, 200),
        ("match-then-inm", {"If-Match": strong, "If-None-Match": strong}, 304),
        ("inm-before-range", {"If-None-Match": strong, "Range": "bytes=1-3"}, 304),
        ("failed-match-before-range", {"If-Match": '"other"', "Range": "bytes=1-3"}, 412),
        ("failed-ius-before-range", {"If-Unmodified-Since": before, "Range": "bytes=1-3"}, 412),
    ]
    for name, headers, status in cases:
        for method in ("GET", "HEAD"):
            # RFC precedence can intentionally differ from nginx, but only when GateAegis meets
            # the explicit status contract below.
            case(f"{name}-{method.lower()}", "/sample.txt", method=method, headers=headers,
                 contract={"status": status, **({"body_bytes": 0} if status == 304 or method == "HEAD" else {})},
                 intentional=True)
    case("passed-match-range", "/sample.txt", headers={"If-Match": strong, "Range": "bytes=1-3"},
         fields=("status", "content-range", "body"), contract={"status": 206, "body": "123", "content-range": "bytes 1-3/10"})
    for name, validator, status in (("if-range-strong", strong, 206), ("if-range-weak", weak, 200),
                                     ("if-range-wrong", '"other"', 200)):
        case(name, "/sample.txt", headers={"If-Range": validator, "Range": "bytes=1-3"},
             fields=("status", "content-range", "body"), contract={"status": status})
    case("head-range", "/sample.txt", method="HEAD", headers={"Range": "bytes=1-3"},
         fields=("status", "content-length", "content-range", "body_bytes"),
         contract={"status": 200, "content-range": None, "content-length": "10", "body_bytes": 0}, intentional=True)
    case("static-post", "/sample.txt", method="POST", body=b"data", fields=("status", "allow"),
         contract={"status": 405, "allow": "GET, HEAD"}, intentional=True)
    for name, path in (("first-index", "/first/"), ("second-index", "/second/"), ("index-routing", "/routed/")):
        case(name, path, fields=("status", "body"))
    for name, path in (("mime-txt", "/sample.txt"), ("unknown-suffix", "/data.unknown"),
                       ("custom-type", "/mapped.custom"), ("location-type", "/typed/file.custom"),
                       ("location-fallback", "/typed/file.unknown")):
        case(name, path, fields=("status", "content-type"))
    for name, encoding in (("gzip", "gzip"), ("identity", "identity"), ("gzip-q-zero", "gzip;q=0, identity")):
        case(f"compression-{name}", "/sample.txt", headers={"Accept-Encoding": encoding},
             fields=("status", "representation", "vary", "body"))
    return rows


def satisfies(actual, contract):
    return all(actual.get(field) in value if isinstance(value, list) else actual.get(field) == value
               for field, value in contract.items())


def record_rows(nginx, ga):
    rows = {}
    if not nginx or not ga:
        return rows
    for name, old in nginx.items():
        new = ga[name]
        expected, actual = old["observed"], new["observed"]
        fields = old["fields"]
        diff = [field for field in fields if expected[field] != actual[field]]
        contract_ok = satisfies(actual, new["contract"])
        if actual.get("status") is None or expected.get("status") is None:
            verdict = "io-error"
        elif not contract_ok:
            verdict = "unintended-difference"
        elif not diff:
            verdict = "agreement"
        elif new["intentional"]:
            verdict = "intentional-difference"
        else:
            verdict = "unintended-difference"
        rows[name] = {"verdict": verdict, "raw_match": not diff, "differences": diff, "contract_ok": contract_ok}
    return rows


def body_probes(port, plan):
    rows = {}
    for label, path, boundary in plan:
        for n in (boundary - 1, boundary, boundary + 1):
            for chunked in (False, True):
                # nginx can begin sending a chunked request to its origin after buffering policy
                # allows it. Compare bytes received only for complete uploads.
                key = f"{label}/{n}/{'chunked' if chunked else 'length'}"
                rows[key] = {"request": {"path": path, "bytes": n, "chunked": chunked},
                             "observed": upload(port, path, n, chunked=chunked),
                             "fields": ("status", "upstream_bytes"), "contract": {}, "intentional": False}
    return rows


def fixture_files(base):
    files(base)
    for path in ("first", "second", "routed", "typed"):
        (base / "html" / path).mkdir()
    for path, body in {"first/index.html": "first index", "first/fallback.html": "unused",
                       "second/fallback.html": "second index", "routed/fallback.html": "file",
                       "typed/file.custom": "type", "typed/file.unknown": "type", "data.unknown": "type",
                       "mapped.custom": "type"}.items():
        (base / "html" / path).write_text(body)
    sample = base / "html" / "sample.txt"
    sample.write_bytes(FILE)
    os.utime(sample, (FIXED_MTIME, FIXED_MTIME))
    sample.with_suffix(".txt.gz").write_bytes(gzip.compress(FILE, mtime=0))


def migrated_suite(nginx, ga, base, source, port, probe):
    fixture_files(base)
    source = wrapped(source)
    (base / "source.conf").write_text(source)
    ng = nginx_args(nginx, base, source)
    ng_test = run([*ng, "-t"], base)
    migrate = [ga, "migrate", "nginx", "--strict", "source.conf", "-o"]
    result = run([*migrate, "site.toml"], base)
    exists = (base / "site.toml").exists()
    data = {"source": source, "nginx_t": ng_test, "strict": result, "destination_created": exists}
    if ng_test["exit"]:
        data["verdict"] = "invalid-nginx-reference"
        return data
    with serve(ng, base, port) as process:
        data["nginx"] = probe(process)
    if result["exit"]:
        sentinel = b"# Existing destination\n"
        target = base / "original.toml"
        target.write_bytes(sentinel)
        retry = run([*migrate, target.name], base)
        retained = target.exists() and target.read_bytes() == sentinel
        directives = re.findall(r"\[MANUAL\] line \d+: `([^`]+)`", result["stderr"])
        data["rejection"] = {"exit": retry["exit"], "retained": retained, "directives": directives}
        data["verdict"] = ("strict-rejection" if directives and set(directives) <= STRICT_APPROVED.get(base.name, set()) and not exists
                           and retry["exit"] and retained and ng_test["exit"] == 0
                           else "unexpected-rejection")
    elif exists:
        check = [ga, "check", "--config", "site.toml"]
        checks = [run([*check, "--syntax-only"], base), run(check, base)]
        data["checks"] = checks
        data["verdict"] = "live" if not any(result["exit"] for result in checks) else "invalid-output"
        if data["verdict"] == "live":
            with serve([ga, "run", "--config", "site.toml"], base, port) as process:
                data["gateaegis"] = probe(process)
    else:
        data["verdict"] = "missing-output"
    return data


def native(ga, base, port, upstream, probe, *, static=False, constrained=False):
    fixture_files(base)
    action = ('{type = "static_files", root = "html", dynamic_compression = false}'
              if static else '{type = "proxy", upstream = "origin"}')
    # Keep the downstream idle deadline outside the upstream's 350 ms deadline so a close
    # on the client side cannot mask the upstream timeout's HTTP status.
    limits = '[limits]\nidle_timeout_ms = 1400\nmax_body_bytes = 262144\n' if constrained else ""
    timeouts = 'response_header_timeout_ms = 350\nstream_idle_timeout_ms = 350\n' if constrained else ""
    config = f"""{limits}
[[listeners]]
id = "local"
protocol = "http"
bind = "{IP}:{port}"
[[upstreams]]
id = "origin"
allowed_cidrs = ["127.0.0.1/32"]
{timeouts}endpoints = [{{addr = "{upstream}"}}]
[[routes]]
listener = "local"
host = "app.test"
path_prefix = "/"
action = {action}
"""
    (base / "site.toml").write_text(config)
    check = run([ga, "check", "--config", "site.toml"], base)
    out = {"source": config, "check": check}
    if check["exit"] == 0:
        with serve([ga, "run", "--config", "site.toml"], base, port) as process:
            out["observed"] = probe(process)
    return out


def frozen(nginx, ga, audit, frozen_output):
    result = run([sys.executable, audit / "compare.py", nginx, ga], audit)
    if frozen_output:
        frozen_output.write_text(result["stdout"], encoding="utf-8")
    if result["exit"] != 0:
        return {"verdict": "blocked", **result}
    intentional = {"head-range": ("206 bytes 1-3/10 3", "200 - 10"),
                   "static-post": ("405 -", "405 GET, HEAD")}
    output = {}
    for row in csv.DictReader(io.StringIO(result["stdout"])):
        name = row["case"]
        verdict = ("agreement" if row["match"] == "1" else "intentional-difference"
                   if intentional.get(name) == (row["nginx"], row["gateaegis"]) else "unintended-difference")
        output[name] = {**row, "verdict": verdict}
    return {"verdict": "live" if len(output) == 48 else "incomplete", "rows": output, "log": result["stderr"]}


def p0_guard(nginx, ga, audit):
    result = run([sys.executable, audit / "compare_p0_design.py", nginx, ga], audit, timeout=45)
    if result["exit"]:
        return {"run": result, "checks": {"guard-ran": False}}
    data = json.loads(result["stdout"])
    fwd = data["forwarding"]
    untrusted = fwd["migrated-untrusted"]["/check?q=one"]["upstream"][0]
    explicit = fwd["migrated-untrusted"]["/explicit?q=one"]["upstream"][0]
    native_fwd = fwd["native-untrusted"]["/check?q=one"]["upstream"][0]
    slash = data["slash"]["gateaegis"]
    checks = {
        "guard-ran": True,
        "untrusted-xff-removed": all(untrusted[field] is None for field in
                                    ("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip")),
        "untrusted-xff-template-scrubbed": explicit["x-request"] is None and explicit["x-forwarded-for"] == [IP],
        "trusted-forwarding": fwd["migrated-trusted"] == fwd["nginx-trusted-real-ip"],
        "native-forwarding": native_fwd["host"] == ["app.test"] and native_fwd["x-forwarded-for"] == [IP],
        "slash-acl": slash["blocked"]["status"] == 403 and not slash["blocked"]["location"],
        "slash-auth": slash["without-credentials"]["status"] == 401 and bool(slash["without-credentials"]["www-authenticate"]),
        "error-page-slash": slash["error-page-target-slash"] == data["slash"]["nginx"]["error-page-target-slash"]
        and slash["error-page-target-slash"]["status"] == 301 and not slash["error-page-target-slash"]["upstream"],
    }
    return {"checks": checks, "observations": data}


def regressions(old, new):
    failures = []
    for name, row in old["frozen"].get("rows", {}).items():
        if row["verdict"] in ("agreement", "intentional-difference") and new["frozen"].get("rows", {}).get(name, {}).get("verdict") not in ("agreement", "intentional-difference"):
            failures.append(f"frozen/{name}")
    for name, base in old["migration"].items():
        current = new["migration"].get(name, {})
        old_mode, new_mode = base["verdict"], current.get("verdict")
        if old_mode == "live" and new_mode != "live" or old_mode == "strict-rejection" and new_mode not in ("live", "strict-rejection"):
            failures.append(f"migration/{name}")
        if old_mode == "strict-rejection" and new_mode == "live":
            for probe, row in current.get("rows", {}).items():
                if row["verdict"] not in ("agreement", "intentional-difference"):
                    failures.append(f"migration/{name}/{probe}")
        for probe, old_row in base.get("rows", {}).items():
            verdict = current.get("rows", {}).get(probe, {}).get("verdict")
            if old_row["verdict"] in ("agreement", "intentional-difference") and verdict not in ("agreement", "intentional-difference"):
                failures.append(f"migration/{name}/{probe}")
    for name, value in old["contract_checks"].items():
        if value and not new["contract_checks"].get(name):
            failures.append(f"contract/{name}")
    return failures


def lifecycle_rows(data):
    if "nginx" not in data or "gateaegis" not in data:
        return {}
    fields = {
        "paced-upload": ("status", "upstream_bytes"), "paced-client-read": ("status", "body_bytes", "incomplete"),
        "cancel-upload": ("client_cancelled",), "cancel-download": ("status", "body_bytes", "client_cancelled"),
        "slow-upstream-headers": ("status",), "slow-upstream-body": ("status", "body_bytes", "incomplete"),
        "stalled-upload": ("wire_status_line", "io_error"), "post-failure-upload": ("status", "upstream_bytes"),
        "post-failure-get": ("status", "body_preview"),
    }
    rows = {}
    for name, observed in fields.items():
        a, b = (data[side]["requests"][name] for side in ("nginx", "gateaegis"))
        differences = [field for field in observed if a.get(field) != b.get(field)]
        rows[name] = {"fields": observed, "raw_match": not differences, "differences": differences,
                      "verdict": "unintended-difference" if differences else "agreement"}
    return rows


def sha256_file(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nginx", type=Path)
    parser.add_argument("gateaegis", type=Path)
    parser.add_argument("--frozen-output", type=Path)
    parser.add_argument("--compare-reference", type=Path)
    args = parser.parse_args()
    nginx, ga = args.nginx.resolve(), args.gateaegis.resolve()
    os.environ.setdefault("RUST_LOG", "info")
    audit = Path(__file__).resolve().parent
    report = {"binaries": {"nginx_version": run([nginx, "-v"], audit)["stderr"].strip(),
                           "nginx_sha256": sha256_file(nginx), "gateaegis_sha256": sha256_file(ga)},
              "frozen": frozen(nginx, ga, audit, args.frozen_output), "p0_guard": p0_guard(nginx, ga, audit),
              "migration": {}, "native": {}}
    with TemporaryDirectory(prefix="gateaegis-p1-", dir="/tmp") as tmp, running(OriginServer()) as origin:
        root = Path(tmp)
        port = available_port()
        peer = f"{IP}:{origin.server_port}"
        listener = f"listen {IP}:{port}; server_name app.test;"
        proxy = f"proxy_pass http://{peer};"
        static = f"root html; index index.html fallback.html; location = /routed/fallback.html {{ return 200 rematched; }}"
        simple_static = f"server {{ {listener} {static} }}"
        variants = {
            "static-default": simple_static,
            "static-types": f"http {{ types {{ text/plain txt; application/x-p1 custom; }} default_type application/x-fallback; server {{ {listener} {static} location /typed/ {{ types {{ text/x-local custom; }} default_type application/x-local; }} }} }}",
            "explicit-compression": f"http {{ gzip_static on; gzip_vary on; server {{ {listener} {static} }} }}",
        }
        for name, source in variants.items():
            data = migrated_suite(nginx, ga, root / name, source, port, lambda _: static_probes(port))
            data["rows"] = record_rows(data.get("nginx"), data.get("gateaegis"))
            report["migration"][name] = data

        plans = {
            "default-body-limit": (f"server {{ {listener} location / {{ {proxy} }} }}",
                                   [("nginx-default", "/upload", MIB), ("gateaegis-default", "/upload", 10 * MIB)]),
            "explicit-global-limit": (f"http {{ client_max_body_size 64k; server {{ {listener} location / {{ {proxy} }} }} }}",
                                      [("http-64k", "/upload", 64 * KIB)]),
            "layered-limit": (f"http {{ client_max_body_size 64k; server {{ {listener} client_max_body_size 48k; location / {{ {proxy} }} location /local/ {{ client_max_body_size 32k; {proxy} }} }} }}",
                              [("server-48k", "/upload", 48 * KIB), ("location-32k", "/local/upload", 32 * KIB)]),
        }
        for name, (source, plan) in plans.items():
            data = migrated_suite(nginx, ga, root / name, source, port, lambda _, plan=plan: body_probes(port, plan))
            data["rows"] = record_rows(data.get("nginx"), data.get("gateaegis"))
            report["migration"][name] = data

        transport = f"""http {{ client_body_timeout 1s; send_timeout 1s;
          server {{ {listener} client_max_body_size 256k;
            location / {{ {proxy} proxy_read_timeout 350ms; proxy_send_timeout 350ms; proxy_request_buffering off; proxy_buffering off; }}
          }}
        }}"""
        transport_data = migrated_suite(nginx, ga, root / "transport", transport, port,
                                        lambda process: lifecycle(port, process, origin))
        transport_data["rows"] = lifecycle_rows(transport_data)
        report["migration"]["transport"] = transport_data
        report["native"]["static"] = native(ga, root / "native-static", port, peer, lambda _: static_probes(port), static=True)
        report["native"]["default-limit"] = native(ga, root / "native-body", port, peer,
            lambda _: body_probes(port, [("native-default", "/upload", 10 * MIB)]))
        report["native"]["explicit-limit"] = native(ga, root / "native-explicit-body", port, peer,
            lambda _: body_probes(port, [("native-256k", "/upload", 256 * KIB)]), constrained=True)
        report["native"]["transport"] = native(ga, root / "native-transport", port, peer,
            lambda process: lifecycle(port, process, origin), constrained=True)
        report["contract_checks"] = contracts(report)
        report = json.loads(json.dumps(report).replace(str(root), "<TEMP>").replace(f":{port}", ":PORT").replace(peer, f"{IP}:ORIGIN"))
    report["frozen"]["counts"] = dict(Counter(row["verdict"] for row in report["frozen"].get("rows", {}).values()))
    for suite in report["migration"].values():
        suite["counts"] = dict(Counter(row["verdict"] for row in suite.get("rows", {}).values()))
    if args.compare_reference:
        report["regressions"] = regressions(json.loads(args.compare_reference.read_text()), report)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    bad_suite = any(data["verdict"] not in ("live", "strict-rejection") for data in report["migration"].values())
    raise SystemExit(int(bool(report.get("regressions")) or report["frozen"]["verdict"] != "live"
                         or bad_suite or not all(report["p0_guard"]["checks"].values())))


def contracts(report):
    native = report["native"]
    checks = {f"p0/{name}": value for name, value in report["p0_guard"]["checks"].items()}
    static = native["static"].get("observed", {})
    checks.update({f"native-static/{name}": satisfies(row["observed"], row["contract"])
                   for name, row in static.items() if row["contract"]})
    for name, field, expected in (("mime-txt", "content-type", "text/plain; charset=utf-8"),
                                  ("unknown-suffix", "content-type", "application/octet-stream"),
                                  ("compression-gzip", "representation", "gzip"),
                                  ("compression-identity", "vary", "Accept-Encoding")):
        checks[f"native-static/{name}"] = static.get(name, {}).get("observed", {}).get(field) == expected
    for suite, limit in (("default-limit", 10 * MIB), ("explicit-limit", 256 * KIB)):
        for name, row in native[suite].get("observed", {}).items():
            size = row["request"]["bytes"]
            actual = row["observed"]
            checks[f"native-limit/{name}"] = (actual["status"], actual.get("upstream_bytes")) == (
                (200, size) if size <= limit else (413, None))
        checks[f"native-{suite}/observed"] = bool(native[suite].get("observed"))
    for name, measured in (("native", native["transport"].get("observed", {})),
                           ("nginx", report["migration"]["transport"].get("nginx", {})),
                           ("migrated", report["migration"]["transport"].get("gateaegis", {}))):
        if not measured and name == "migrated":
            continue
        requests = measured.get("requests", {})
        checks[f"transport/{name}/recovered"] = all(requests.get(key, {}).get("status") == 200 for key in
                                                    ("paced-upload", "paced-client-read", "post-failure-upload", "post-failure-get"))
        checks[f"transport/{name}/origin-idle"] = measured.get("origin_active_after") == 0
        slow = requests.get("slow-upstream-body", {})
        header_timeout = requests.get("slow-upstream-headers", {})
        allowed = (503, 504) if name == "native" else (504,)
        checks[f"transport/{name}/slow-header-timeout"] = (header_timeout.get("status") in allowed
                                                           and 200 <= header_timeout.get("elapsed_ms", 0) <= 750)
        checks[f"transport/{name}/slow-body-terminates"] = (slow.get("status"), slow.get("body_bytes"), slow.get("incomplete")) == (200, 3, True)
        checks[f"transport/{name}/stalled-upload-ended"] = "io_error" not in requests.get("stalled-upload", {}) and "wire_status_line" in requests.get("stalled-upload", {})
    return checks


if __name__ == "__main__":
    main()
