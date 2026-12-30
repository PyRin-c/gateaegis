#!/usr/bin/env python3
"""Run the locked workspace suite and Policy B once and record requirement-level results."""

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS = ROOT / "docs/security/requirements.toml"
CARGO = ["cargo", "test", "--workspace", "--all-targets", "--locked"]
POLICY = ["scripts/policy_b_check.py", "--all-targets"]
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SUMMARY = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out;", re.MULTILINE
)
CASE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)(?:, .*)?$", re.MULTILINE)


def load_requirements(path: Path = REQUIREMENTS) -> list[dict]:
    with path.open("rb") as file:
        data = tomllib.load(file)
    records = data["requirements"]
    expected = {f"SEC-{n:03}": "cargo-tests" for n in range(1, 6)}
    expected.update({
        "SEC-006": "policy-script",
        "SEC-007": "release-workflow",
        "SEC-008": "cargo-tests",
        "SEC-009": "cargo-tests",
        "SEC-010": "cargo-tests",
        "SEC-011": "cargo-tests",
        "SEC-012": "cargo-tests",
        "SEC-013": "cargo-tests",
        "SEC-014": "cargo-tests",
        "SEC-015": "cargo-tests",
        "SEC-016": "cargo-tests",
    })
    if data["schema_version"] != 1 or len({r["id"] for r in records}) != len(records):
        raise ValueError("invalid register version or duplicate requirement")
    for record in records:
        key = record["id"]
        if not all(record[field] for field in ("title", "control", "scope", "evidence", "tests", "implementation")):
            raise ValueError(f"incomplete requirement: {key}")
        mode = record["verification"]
        if key in expected and mode != expected[key]:
            raise ValueError(f"wrong verification method for {key}")
        if mode not in expected.values():
            raise ValueError(f"unknown verification method for {key}")
        for reference in record["implementation"] + record["tests"]:
            if not (ROOT / reference.partition("::")[0]).is_file():
                raise ValueError(f"missing reference for {key}: {reference}")
        if mode == "cargo-tests":
            for reference in record["tests"]:
                if not reference.partition("::")[2]:
                    raise ValueError(f"missing test name for {key}: {reference}")
    if expected.keys() - {record["id"] for record in records}:
        raise ValueError("missing required security control")
    return records


def assess(records: list[dict], log: str, cargo_exit: int, policy_exit: int) -> dict:
    clean = ANSI.sub("", log)
    cases: dict[str, list[str]] = {}
    for name, status in CASE.findall(clean):
        cases.setdefault(name, []).append(status)
    suites = SUMMARY.findall(clean)
    counts = {"suites": len(suites)}
    for i, field in enumerate(("passed", "failed", "ignored", "measured", "filtered"), 1):
        counts[field] = sum(int(suite[i]) for suite in suites)
    passed = (
        cargo_exit == policy_exit == 0 and counts["passed"] > 0
        and not (counts["failed"] or counts["ignored"] or counts["filtered"])
        and all(s[0] == "ok" for s in suites)
    )
    results = []
    for record in records:
        result = dict(record)
        if record["verification"] == "cargo-tests":
            checks = {ref: cases.get(ref.partition("::")[2], []) for ref in record["tests"]}
            result["observed"] = checks
            # A renamed, ambiguous, ignored or absent test cannot silently satisfy a requirement.
            ok = all(outcomes == ["ok"] for outcomes in checks.values())
            result["result"] = "passed" if ok else "failed"
            passed &= ok
        elif record["verification"] == "policy-script":
            result["result"] = "passed" if policy_exit == 0 else "failed"
        else:
            result["result"] = "requires-tag-verification"
        results.append(result)
    return {"test_summary": counts, "ci_checks_passed": passed, "requirements": results}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def capture(command: list[str]) -> tuple[int, str]:
    """Stream normal output and keep only a temporary copy for parsing."""
    lines = []
    with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          encoding="utf-8", errors="replace") as process:
        for line in process.stdout:
            print(line, end="", flush=True)
            lines.append(line)
    return process.returncode, "".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    records = load_requirements()
    report = {
        "schema_version": 1,
        "started_at": now(),
        "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "run_id": os.getenv("GITHUB_RUN_ID"),
        "run_attempt": os.getenv("GITHUB_RUN_ATTEMPT"),
        "rustc": subprocess.check_output(["rustc", "-vV"], text=True).strip(),
        "platform": sys.platform,
    }
    cargo_exit, tests = capture(CARGO)
    policy_exit, policy = capture([sys.executable, *POLICY])
    report.update(assess(records, tests, cargo_exit, policy_exit))
    report["finished_at"] = now()
    report["commands"] = [
        {"args": CARGO, "exit_code": cargo_exit},
        {"args": ["python", *POLICY], "exit_code": policy_exit,
         "targets": re.findall(r"^Policy B passed for (\S+) ", policy, re.MULTILINE)},
    ]
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for check in report["requirements"]:
        print(f"{check['id']} {check['result']} - {check['title']}")
    return cargo_exit or policy_exit or (0 if report["ci_checks_passed"] else 2)


if __name__ == "__main__":
    sys.exit(main())
