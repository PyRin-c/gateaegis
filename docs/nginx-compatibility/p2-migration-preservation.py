#!/usr/bin/env python3
"""Compare unchanged legacy and native TOML using before and after executables."""

import argparse
import hashlib
import importlib
import json
from pathlib import Path
import tempfile

from compare_p2 import nginx_input, run


live = importlib.import_module("p2-migration-supplement")
NATIVE = """[[listeners]]
id = "http"
bind = "127.0.0.1:{port}"
protocol = "http"

[maps.result]
source = "$http_x_marker"
default = "other"

[[maps.result.entries]]
pattern = "~^before"
value = "first"

[[maps.result.entries]]
pattern = "before"
value = "matched"

[[routes]]
listener = "http"
host = "special.test"
path_prefix = "/"

[routes.action]
type = "static_files"
root = "html"
precompressed = false

[routes.sub_filter]
types = ["text/plain"]

[[routes.sub_filter.rules]]
pattern = "before"
replacement = "$result"
once = false
"""

LEGACY_TABLE = (
    "map $http_x_marker $result { ~^before first; before matched; default other; }"
)
LEGACY_CASE = live.with_table(LEGACY_TABLE, "$result")
PROBES = [
    live.Probe("/probe.html", live.body_for("before")),
    live.Probe("/probe.txt", live.body_for("first")),
    live.Probe("/probe.txt", live.body_for("other"), marker="BeFoRe"),
]


def prepare(directory):
    directory.mkdir()
    (directory / "html").mkdir()
    live.bodies(directory)


def compare(name, directory, port, before, after, config):
    def observe(cli):
        check = run(cli, directory, "check", "--config", config.name)
        requests = None
        if check["exit"] == 0:
            requests = live.responses([cli, "run", "--config", config.name], directory, port, PROBES)
        return {"check": check, "responses": requests}

    original = config.read_bytes()
    old = observe(before)
    new = observe(after)
    retained = config.read_bytes() == original
    checks = [old["responses"], new["responses"]]
    passed = retained and old["responses"] == new["responses"] and all(
        requests and all(row["matches_expected"] for row in requests) for requests in checks
    )
    return {"name": name, "before": old, "after": new, "retained": retained,
            "same_responses": old["responses"] == new["responses"], "passed": bool(passed)}


def digest(path):
    with path.open("rb") as executable:
        return hashlib.file_digest(executable, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True, help="pre-P2 executable, built from 4431972")
    parser.add_argument("--after", type=Path, required=True, help="latest executable")
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    before, after = (path.resolve(strict=True) for path in (args.before, args.after))
    with tempfile.TemporaryDirectory(prefix="p2-preservation-", dir=args.work_dir) as temp:
        native = Path(temp) / "native"
        prepare(native)
        port = live.fresh_port()
        config = native / "native.toml"
        config.write_text(NATIVE.format(port=port), encoding="utf-8")
        native_result = compare("native", native, port, before, after, config)

        legacy = Path(temp) / "legacy"
        prepare(legacy)
        port = live.fresh_port()
        source = nginx_input(LEGACY_CASE, mixed=False).replace(":18180;", f":{port};")
        (legacy / "nginx.conf").write_text(source, encoding="utf-8")
        config = legacy / "legacy.toml"
        migration = run(before, legacy, "migrate", "nginx", "nginx.conf", "--strict", "-o", config.name)
        legacy_result = {"name": "legacy", "passed": False}
        if migration["exit"] == 0 and config.is_file():
            legacy_result = compare("legacy", legacy, port, before, after, config)
        legacy_result["generated_with"] = migration
    report = {"sha256": {"before": digest(before), "after": digest(after)},
              "cases": [native_result, legacy_result]}
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return int(not all(record["passed"] for record in report["cases"]))


if __name__ == "__main__":
    raise SystemExit(main())
