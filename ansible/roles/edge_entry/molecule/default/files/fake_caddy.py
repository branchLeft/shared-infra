#!/usr/bin/python3
"""A stand-in for Caddy's admin socket, for the scenario's container, which has no Caddy.

Test setup only, never part of the role. It answers the two requests the entry program makes: a
read of the configuration, which holds the routes Caddy was last told to load, and a load of the
Caddyfile, which adopts the routes file the way Caddy's `import` does and answers 200 when the
body is the file the host holds. The program therefore ends a publish or a withdraw with a served
result, as on edge-t. It forks into the background and returns at once; the caller waits for the
socket.
"""

import http.server
import json
import os
import socketserver
import sys

SOCKET = "/var/lib/branchleft/edge-admin/admin.sock"
CADDYFILE = "/opt/branchleft/edge/caddy/Caddyfile"
ROUTES = "/etc/branchleft/edge-tenants/routes.map"
PLACEHOLDER = "{tenant_upstream}"

running: dict[str, str] = {}


def read_routes() -> dict[str, str]:
    with open(ROUTES, encoding="utf-8") as handle:
        pairs = [
            line.split(" ")
            for line in handle.read().splitlines()
            if line and not line.startswith("#")
        ]
    return {host: upstream for host, upstream in pairs}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def reply(self, status: int, body: bytes = b"") -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/config/":
            self.reply(404)
            return
        table: dict[str, object] = {
            "handler": "map",
            "destinations": [PLACEHOLDER],
            "source": "{http.request.host}",
        }
        if running:
            table["mappings"] = [{"input": k, "outputs": [v]} for k, v in sorted(running.items())]
        config = {"apps": {"http": {"servers": {"srv0": {"routes": [{"handle": [table]}]}}}}}
        self.reply(200, json.dumps(config).encode())

    def do_POST(self) -> None:  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with open(CADDYFILE, "rb") as handle:
            held = handle.read()
        if (
            self.path != "/load"
            or self.headers.get("Content-Type") != "text/caddyfile"
            or body != held
        ):
            self.reply(400, b'{"error":"refused"}')
            return
        running.clear()
        running.update(read_routes())
        self.reply(200)


def main() -> int:
    if os.fork() != 0:
        return 0
    os.setsid()
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    server = socketserver.UnixStreamServer(SOCKET, Handler)
    os.chmod(SOCKET, 0o600)
    if os.fork() != 0:
        os._exit(0)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
