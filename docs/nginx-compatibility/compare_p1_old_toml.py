"""Compare reuse of P0-generated TOML with a fresh P1 nginx migration."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from compare import IP, available_port, command, serve
from compare_p0 import nginx_args, running
from compare_p1 import MIB, fixture_files, response, run
from compare_p1_transport import OriginServer, upload


def observe(argv, base, port):
    with serve(argv, base, port):
        static = {f"{path}/{encoding}": response(port, path, headers={"Accept-Encoding": encoding})
                  for path in ("/note.txt", "/data.unknown") for encoding in ("identity", "gzip")}
        bodies = {f"{size}/{'chunked' if chunked else 'length'}": upload(port, "/upload", size, chunked=chunked)
                  for size in (MIB, MIB + 1, 10 * MIB, 10 * MIB + 1) for chunked in (False, True)}
    return {"static": static, "request_body": bodies}


def differences(first, second):
    fields = {"static": ("status", "content-type", "vary", "representation", "body"),
              "request_body": ("status", "upstream_bytes", "io_error")}
    return {group: {label: [field for field in keys if expected.get(field) != second[group][label].get(field)]
                    for label, expected in first[group].items()} for group, keys in fields.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx", "p0", "p1"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    nginx, p0, p1 = (getattr(args, name).resolve() for name in ("nginx", "p0", "p1"))
    with TemporaryDirectory(prefix="gateaegis-p1-old-toml-", dir="/tmp") as work, running(OriginServer()) as origin:
        base = Path(work) / "site"
        fixture_files(base)
        (base / "html/note.txt").write_text("plain note")
        (base / "html/note.txt.gz").write_bytes(gzip.compress(b"plain note", mtime=0))
        port = available_port()
        peer = f"{IP}:{origin.server_port}"
        source = f"""events {{}}
http {{ server {{ listen {IP}:{port}; server_name app.test; root html;
    location /upload {{ proxy_pass http://{peer}; }}
    location / {{ }}
}} }}
"""
        (base / "source.conf").write_text(source)
        ng = nginx_args(nginx, base, source)
        command([*ng, "-t"], base)
        migrations = {}
        for name, ga in (("p0", p0), ("p1", p1)):
            migrations[name] = run([ga, "migrate", "nginx", "--strict", "source.conf", "-o", f"{name}.toml"], base)
            if migrations[name]["exit"] != 0:
                raise RuntimeError(migrations[name])
        old = base / "p0.toml"
        original = old.read_bytes()
        result = {"source": source, "migration": migrations, "p0_original_sha256": hashlib.sha256(original).hexdigest(),
                  "generated_p0_toml": original.decode(), "generated_p1_toml": (base / "p1.toml").read_text(),
                  "nginx": observe(ng, base, port)}
        for label, ga, filename in (("p0_using_p0_toml", p0, "p0.toml"),
                                    ("p1_using_p0_toml", p1, "p0.toml"),
                                    ("p1_regenerated_from_nginx", p1, "p1.toml")):
            checks = [run([ga, "check", "--config", filename, *extra], base) for extra in ([], ["--syntax-only"])]
            result[label] = {"config": filename, "checks": checks}
            if not any(check["exit"] for check in checks):
                result[label].update(observe([ga, "run", "--config", filename], base, port))
        result["p0_toml_retained"] = old.read_bytes() == original
        result["differences"] = {}
        for label, first, second in (("upgrade_same_toml", "p0_using_p0_toml", "p1_using_p0_toml"),
                                     ("p1_remigration_vs_nginx", "nginx", "p1_regenerated_from_nginx")):
            if "static" in result[first] and "static" in result[second]:
                result["differences"][label] = differences(result[first], result[second])
        output = json.dumps(result, ensure_ascii=False, indent=2).replace(str(base), "<TEMP>")
        print(output.replace(f":{port}", ":PORT").replace(peer, f"{IP}:ORIGIN"))


if __name__ == "__main__":
    main()
