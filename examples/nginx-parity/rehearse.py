"""Run nginx and GateAegis against independent synthetic loopback echo origins."""

import argparse
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time


HERE = Path(__file__).resolve().parent
LOOPBACK = "127.0.0.1"


class EchoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.respond(200)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if size != len(b"synthetic request"):
            self.respond(400)
            return
        valid = (self.headers.get_all("x-parity-input") == ["blue"]
                 and self.rfile.read(size) == b"synthetic request")
        self.respond(200 if valid else 400)

    def respond(self, status):
        body = b"synthetic response"
        self.send_response_only(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "text/plain")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Parity-Output", "first")
        self.send_header("X-Parity-Output", "second")
        self.send_header("X-GateAegis-Parity-Backend", self.server.backend)
        self.send_header("X-GateAegis-Parity-Uri", self.path)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class EchoServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(2)
        return conn, address


@contextmanager
def echo(backend):
    with EchoServer((LOOPBACK, 0), EchoHandler) as server:
        server.backend = backend
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def reserve_port(stack):
    listener = stack.enter_context(socket.socket())
    listener.bind((LOOPBACK, 0))
    return listener, listener.getsockname()[1]


def checked(argv, lab, label):
    result = subprocess.run(argv, cwd=lab, timeout=15, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise RuntimeError(label)


@contextmanager
def serve(argv, lab, reservation, port, label):
    reservation.close()
    env = dict(os.environ, RUST_LOG="off")
    with subprocess.Popen(argv, cwd=lab, env=env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        try:
            deadline = time.monotonic() + 10
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection((LOOPBACK, port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError(label)
            yield
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def prepare_tls(lab, openssl):
    p256 = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    checked([openssl, "req", "-new", "-x509", *p256, "-days", "1", "-subj", "/CN=Parity lab root",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
             "-keyout", "root.key", "-out", "root.pem"], lab, "creating the fixture trust root")
    checked([openssl, "req", "-new", *p256, "-subj", "/CN=parity.test", "-keyout", "server.key",
             "-out", "server.csr"], lab, "creating the fixture TLS identity")
    (lab / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\n"
                                 "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:parity.test\n",
                                 encoding="ascii")
    checked([openssl, "x509", "-req", "-days", "1", "-in", "server.csr", "-CA", "root.pem",
             "-CAkey", "root.key", "-CAcreateserial", "-extfile", "leaf.ext", "-out", "server.pem"],
            lab, "signing the fixture TLS identity")


def prepare_config(lab, nginx_port, gate_port, blue, green, openssl):
    replacements = {"@NGINX_PORT@": nginx_port, "@GATEAEGIS_PORT@": gate_port,
                    "@BLUE_PORT@": blue, "@GREEN_PORT@": green}
    nginx = (HERE / "nginx.conf").read_text(encoding="utf-8")
    gate = (HERE / "gateaegis.toml").read_text(encoding="utf-8")
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    if openssl:
        prepare_tls(lab, openssl)
        nginx = nginx.replace("listen 127.0.0.1:@NGINX_PORT@;", """listen 127.0.0.1:@NGINX_PORT@ ssl;
        ssl_certificate server.pem;
        ssl_certificate_key server.key;
        ssl_protocols TLSv1.3;""")
        gate = gate.replace("[[listeners]]", '[tls_profiles.parity]\npolicy = "compatible"\n\n[[listeners]]')
        gate = gate.replace('protocol = "http"', 'protocol = "https"\ntls_profile = "parity"\n'
                            'strict_sni = true\ncertificates = ["fixture"]')
        gate += '''
[[certificates]]
id = "fixture"
server_names = ["parity.test"]
[certificates.source]
type = "files"
certificate = "server.pem"
private_key = "server.key"
'''
        for case in cases["cases"]:
            case["tls"] = {"server_name": "parity.test", "version": "1.3", "alpn": "http11"}
    for token, port in replacements.items():
        nginx = nginx.replace(token, str(port))
        gate = gate.replace(token, str(port))
    (lab / "nginx.conf").write_text(nginx, encoding="utf-8")
    (lab / "gateaegis.toml").write_text(gate, encoding="utf-8")
    password_file = lab / "fixture.htpasswd"
    password_file.write_text("fixture:{PLAIN}parity\n", encoding="ascii")
    password_file.chmod(0o600)
    return cases


def compare(argv, lab, manifest, label):
    (lab / "cases.json").write_text(json.dumps(manifest), encoding="utf-8")
    output = subprocess.run(argv, cwd=lab, timeout=20, capture_output=True, check=False)
    try:
        report = json.loads(output.stdout)
    except (ValueError, UnicodeError):
        raise RuntimeError("reading the masked comparison report") from None
    print(json.dumps({"rehearsal": label, "exit_code": output.returncode, "report": report}))
    return output.returncode, report


def run(args):
    with tempfile.TemporaryDirectory(prefix="gateaegis-nginx-parity-") as tmp, ExitStack() as stack:
        lab = Path(tmp)
        blue = stack.enter_context(echo("blue"))
        green = stack.enter_context(echo("green"))
        nginx_sock, nginx_port = reserve_port(stack)
        gate_sock, gate_port = reserve_port(stack)
        manifest = prepare_config(lab, nginx_port, gate_port, blue, green, args.openssl)
        nginx = [args.nginx, "-p", tmp + os.sep, "-c", str(lab / "nginx.conf"), "-e", "stderr"]
        gate = [args.gateaegis, "run", "-c", "gateaegis.toml"]
        checked([*nginx, "-t"], lab, "checking the isolated nginx configuration")
        checked([args.gateaegis, "check", "-c", "gateaegis.toml"], lab, "checking GateAegis configuration")
        stack.enter_context(serve(nginx, lab, nginx_sock, nginx_port, "starting isolated nginx"))
        stack.enter_context(serve(gate, lab, gate_sock, gate_port, "starting isolated GateAegis"))

        command = [args.gateaegis, "migrate", "compare-nginx", "--nginx", f"{LOOPBACK}:{nginx_port}",
                   "--gateaegis", f"{LOOPBACK}:{gate_port}", "--cases", "cases.json", "--json"]
        if args.openssl:
            command.extend(["--ca-bundle", "root.pem"])
        code, report = compare(command, lab, {"version": 1, "cases": manifest["cases"][:2]}, "forwarding")
        if code != 0 or not report["cutover_ready"]:
            return 1

        code, report = compare(command, lab, manifest, "default_denials")
        if code != 2 or report["cutover_ready"] or len(report["cases"]) != 4:
            return 1
        for case in report["cases"][2:]:
            codes = {finding["code"] for finding in case["findings"]}
            if "body" not in codes or not codes <= {"body", "content_type", "headers", "expected_header"}:
                return 1
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True, help="trusted local nginx executable")
    parser.add_argument("--gateaegis", type=Path, required=True, help="local GateAegis executable")
    parser.add_argument("--https", action="store_true", help="create ephemeral HTTPS fixture with local OpenSSL")
    args = parser.parse_args()
    args.nginx = args.nginx.resolve()
    args.gateaegis = args.gateaegis.resolve()
    args.openssl = shutil.which("openssl") if args.https else None
    if args.https and not args.openssl:
        parser.exit(1, "Rehearsal requires a local openssl executable for HTTPS.\n")
    try:
        return run(args)
    except RuntimeError as error:
        parser.exit(1, f"Rehearsal failed while {error}.\n")
    except (OSError, subprocess.TimeoutExpired):
        parser.exit(1, "Rehearsal could not complete a local process or file operation.\n")


if __name__ == "__main__":
    raise SystemExit(main())
