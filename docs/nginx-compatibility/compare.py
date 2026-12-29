"""Local POSIX smoke comparison. Python 3.11+, two trusted executables, no live traffic."""
import argparse
import contextlib
import csv
import gzip
import http.client
import http.server
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

IP = "127.0.0.1"
HOST = "app.test"


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        response = self.path
        status = 200
        if self.path.startswith("/headers"):
            response = "|".join(self.headers.get(k, "-") for k in
                                ("Host", "X-Forwarded-Proto", "X-Test", "X-Forwarded-For"))
        elif self.path == "/failure":
            status, response = 503, "busy"
        elif self.path == "/cached":
            self.server.hits += 1
            response = f"origin-{self.server.hits}"
        self.send_response(status)
        if self.path == "/cached":
            self.send_header("Cache-Control", "public, max-age=120")
        if self.path == "/jump":
            self.send_header("Location", f"http://{IP}:{self.server.server_port}/next")
            self.send_header("Set-Cookie", "sid=example; Path=/")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response.encode())

    def do_POST(self):
        size = len(self.rfile.read(int(self.headers["Content-Length"])))
        data = str(size).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def available_port():
    with socket.socket() as sock:
        sock.bind((IP, 0))
        return sock.getsockname()[1]


def command(args, folder, check=True):
    r = subprocess.run(args, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=15)
    if check and r.returncode:
        raise RuntimeError(f"{args}: {r.stdout}")
    return r


@contextlib.contextmanager
def serve(args, folder, port):
    with (folder / "run.log").open("wb") as log:
        proc = subprocess.Popen(args, cwd=folder, stdout=log, stderr=log)
        try:
            for _ in range(250):
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection((IP, port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.02)
            else:
                raise RuntimeError("timed out starting server")
            if proc.poll() is not None:
                raise RuntimeError((folder / "run.log").read_text())
            yield proc
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def fetch(port, path, method="GET", host=HOST, data=None, **headers):
    conn = http.client.HTTPConnection(IP, port, timeout=5)
    try:
        conn.request(method, path, body=data, headers={"Host": host, **headers})
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        conn.close()


def observations(port, origin):
    origin.hits = 0
    out = {}
    _, h, _ = fetch(port, "/a.txt")
    etag, mod = h["etag"], h["last-modified"]

    def case(label, path, fields="", **kw):
        status, headers, body = fetch(port, path, **kw)
        values = [str(status)]
        for field in fields.split():
            if field == "body":
                value = ("[GateAegis default]" if body.startswith(b'{"server":"GateAegis"')
                         else body.decode("utf-8", errors="replace")[:100])
            elif field == "representation":
                value = "gzip" if headers.get("content-encoding") == "gzip" else "identity"
                if value == "gzip":
                    body = gzip.decompress(body)
            else:
                value = headers.get(field, "-")
            values.append(value.replace(f":{port}", ":PORT").replace(
                f":{origin.server_port}", ":ORIGIN").replace("\n", "\\n"))
        key = (label, kw.get("host", HOST), kw.get("method", "GET"), path,
               ("status " + fields).strip())
        out[key] = " ".join(values)

    case("file", "/a.txt", "body content-length accept-ranges")
    case("mime", "/a.txt", "content-type vary")
    case("unknown-extension", "/asset.unknown", "content-type")
    case("head", "/a.txt", "content-length body", method="HEAD")
    case("range", "/a.txt", "content-range body", Range="bytes=2-5")
    case("suffix-range", "/a.txt", "content-range body", Range="bytes=-3")
    case("unsatisfiable-range", "/a.txt", "content-range", Range="bytes=30-40")
    case("head-range", "/a.txt", "content-range content-length", method="HEAD", Range="bytes=1-3")
    case("if-range", "/a.txt", "body", Range="bytes=2-5", **{"If-Range": etag})
    case("if-none-match", "/a.txt", **{"If-None-Match": etag})
    case("if-modified-since", "/a.txt", **{"If-Modified-Since": mod})
    case("if-match", "/a.txt", **{"If-Match": '"other"'})
    case("if-unmodified-since", "/a.txt", **{"If-Unmodified-Since": "Sat, 01 Jan 2000 00:00:00 GMT"})
    case("precompressed", "/a.txt", "representation body", **{"Accept-Encoding": "gzip"})
    case("folder", "/dir?q=1", "location")
    case("folder-index", "/dir/", "body")
    case("empty-folder", "/empty/")
    case("multiple-index", "/second/")
    case("index-routing", "/reroute/", "body")
    case("missing", "/missing.txt")
    case("static-post", "/a.txt", "allow", method="POST", data=b"abc")
    case("alias", "/assets/a.txt", "body")
    case("spa", "/spa/item", "body")
    case("error-page", "/err/missing", "body")
    case("plain-host", "/", "body", host="solo.test")
    case("server-root", "/a.txt", "body", host="solo.test")
    case("server-return", "/special", "location", host="moved.test")
    case("unknown-host", "/a.txt", "body", host="unlisted.test")
    case("wildcard", "/", "body", host="a.wild.test")
    case("multi-wildcard", "/", "body", host="a.b.wild.test")
    case("add-header", "/fixed", "x-site body")
    case("variable-header", "/var?q=one", "x-args x-query")
    case("return-vars", "/echo?q=one", "body")
    case("relative-redirect", "/rel", "location")
    case("rewrite", "/old/item?q=1", "location")
    case("regex", "/file.JPG", "body")
    case("priority", "/images/file.JPG", "body")
    case("proxy-default-headers", "/headers", "body")
    case("proxy-explicit-headers", "/headers/set?p=1", "body")
    case("proxy-prefix", "/api/hello?q=1", "body")
    case("proxy-no-slash", "/api", "location")
    case("proxy-redirect", "/jump", "location set-cookie")
    case("proxy-503", "/failure", "body")
    case("proxy-intercept", "/failure", "body", host="error.test")
    case("proxy-post", "/post", "body", method="POST", data=b"x" * 1024)
    case("proxy-large-post", "/post", method="POST", data=b"x" * 1100000)
    case("cache-first", "/cached", "body")
    case("cache-second", "/cached", "body")
    return out


def setup(base, port, origin):
    root = base / "www"
    for sub in ("dir", "empty", "second", "reroute"):
        (root / sub).mkdir(parents=True)
    for name, content in {"a.txt": "0123456789", "asset.unknown": "abc",
                          "dir/index.html": "directory", "second/other.html": "second",
                          "reroute/index.html": "disk", "index.html": "home",
                          "error.html": "error"}.items():
        (root / name).write_text(content)
    (root / "a.txt.gz").write_bytes(gzip.compress(b"0123456789"))
    upstream = f"http://{IP}:{origin}"
    listen = f"listen {IP}:{port}"
    source = f"""
events {{ worker_connections 256; }}
http {{
  access_log off;
  proxy_cache_path {base}/cache keys_zone=demo:2m max_size=10m;
  server {{
    {listen} default_server;
    server_name {HOST};
    root {root};
    index index.html other.html;
    add_header X-Site demo;
    location / {{ }}
    location /assets/ {{ alias {root}/; }}
    location /spa/ {{ try_files $uri /index.html; }}
    location /err/ {{ error_page 404 /error.html; }}
    location = /reroute/index.html {{ return 200 routed; }}
    location = /fixed {{ return 200 fixed; }}
    location = /var {{ add_header X-Args $args; add_header X-Query $arg_q; return 200 named; }}
    location = /echo {{ return 200 "$host$request_uri"; }}
    location = /rel {{ return 302 /next; }}
    location /old/ {{ rewrite ^/old/(.*)$ /new/$1 permanent; }}
    location ~* [.]jpg$ {{ return 200 regex; }}
    location ^~ /images/ {{ return 200 prefix; }}
    location /headers {{ proxy_pass {upstream}; }}
    location /headers/set {{
      proxy_pass {upstream};
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Test $request_uri;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }}
    location /api/ {{ proxy_pass {upstream}/; }}
    location /jump {{ proxy_pass {upstream}; proxy_cookie_path / /app/; }}
    location /failure {{ proxy_pass {upstream}; }}
    location /post {{ proxy_pass {upstream}; }}
    location /cached {{ proxy_pass {upstream}; proxy_cache demo; }}
  }}
  server {{ {listen}; server_name solo.test; root {root};
    location = / {{ return 200 solo; }}
  }}
  server {{ {listen}; server_name moved.test; return 301 https://new.test/;
    location = /special {{ return 200 special; }}
  }}
  server {{ {listen}; server_name *.wild.test; return 200 wild; }}
  server {{ {listen}; server_name error.test; root {root};
    location /failure {{ proxy_pass {upstream}; error_page 503 /error.html; }}
    location = /error.html {{ }}
  }}
}}
"""
    (base / "source.conf").write_text(source)
    # Only nginx needs private paths for these process and packaging defaults.
    paths = "".join(f"{name}_temp_path {base}/{name};\n" for name in
                    ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"])
    (base / "nginx.conf").write_text(
        f"pid {base}/test.pid;\nerror_log stderr error;\n" + source.replace("http {", "http {\n" + paths))


def reload_check(base, ga, port, proc):
    """Check publication, retention on rejection and recovery via SIGHUP."""
    config = base / "test.toml"
    original = config.read_text()
    version = original.replace('body = "fixed"', 'body = "updated"')
    if original == version:
        raise RuntimeError("fixture changed")

    def publish(text, expected, messages):
        before = (base / "run.log").stat().st_size
        config.write_text(text)
        proc.send_signal(signal.SIGHUP)
        for _ in range(250):
            log = (base / "run.log").read_bytes()[before:]
            if any(message in log for message in messages):
                break
            time.sleep(0.02)
        else:
            raise RuntimeError((base / "run.log").read_text()[-2000:])
        code, _, body = fetch(port, "/fixed")
        if (code, body) != (200, expected):
            raise RuntimeError(f"reload: {code} {body!r}")

    ok = (b"reload succeeded",)
    reject = (b"SIGHUP reload rejected", b"SIGHUP reload did not complete successfully")
    publish(version, b"updated", ok)
    publish("[invalid", b"updated", reject)
    publish(original.replace(f'bind = "{IP}:{port}"', f'bind = "{IP}:{available_port()}"'),
            b"updated", reject)
    publish(original, b"fixed", ok)
    print("SIGHUP: update, malformed input, changed bind, restoration OK", file=sys.stderr)


def compare(base, ng, ga, origin):
    port = available_port()
    setup(base, port, origin.server_port)
    cmd = [ng, "-p", str(base) + "/", "-e", "stderr", "-c", str(base / "nginx.conf"),
           "-g", "daemon off;"]
    command([*cmd, "-t"], base)
    migrate = command([ga, "migrate", "nginx", "--strict", "source.conf", "-o", "test.toml"], base)
    print(migrate.stdout, file=sys.stderr)
    command([ga, "check", "--config", "test.toml"], base)
    with serve(cmd, base, port):
        expected = observations(port, origin)
    with serve([ga, "run", "--config", "test.toml"], base, port) as proc:
        actual = observations(port, origin)
        reload_check(base, ga, port, proc)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["case", "host", "method", "path", "fields", "nginx", "gateaegis", "match"])
    for key, result in expected.items():
        writer.writerow([*key, result, actual[key], int(result == actual[key])])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("nginx", type=Path)
    ap.add_argument("gateaegis", type=Path)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="compare-", dir="/tmp") as tmp, \
            http.server.ThreadingHTTPServer((IP, 0), Origin) as origin:
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            compare(Path(tmp), args.nginx.resolve(), args.gateaegis.resolve(), origin)
        finally:
            origin.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
