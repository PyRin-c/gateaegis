"""Run a Python HTTP application and GateAegis together after 'python -m pip install .'."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateaegis import Request, Response, Server, proxy_config


class App(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"Hello from the Python application\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def on_request(request: Request) -> Response | None:
    if request.path == "/healthz":
        return Response(200, "Hello from the GateAegis hook\n")
    return None


def main() -> None:
    with (
        ThreadingHTTPServer(("127.0.0.1", 0), App) as app,
        Server(proxy_config(app.server_port), on_request=on_request) as proxy,
    ):
        host, port = proxy.addresses["http"]
        print(
            f"Open http://{host}:{port}/ or /healthz. Press Ctrl+C to stop.", flush=True
        )
        try:
            app.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
