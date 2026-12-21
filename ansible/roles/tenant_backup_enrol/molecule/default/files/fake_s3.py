#!/usr/bin/python3
"""A stand-in for the object store, for the role's container test only. Path-style S3 over TLS:
PUT, GET, DELETE of an object and ListObjectsV2, kept as files. It checks nothing about signatures:
the test is about who runs what, with which owner and mode, not about the store."""

import http.server
import os
import ssl
import sys
import urllib.parse
from xml.sax.saxutils import escape

ROOT = sys.argv[1]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:  # noqa: ANN002
        pass

    def _path(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlsplit(self.path)
        return urllib.parse.unquote(parsed.path), urllib.parse.parse_qs(parsed.query)

    def _send(self, status: int, body: bytes = b"") -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self) -> None:  # noqa: N802
        path, _ = self._path()
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        target = os.path.join(ROOT, path.lstrip("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(data)
        self._send(200)

    def do_GET(self) -> None:  # noqa: N802
        path, query = self._path()
        parts = path.strip("/").split("/", 1)
        if len(parts) == 1 or not parts[1]:
            bucket = parts[0]
            prefix = query.get("prefix", [""])[0]
            base = os.path.join(ROOT, bucket)
            keys = []
            for directory, _, names in os.walk(base):
                for name in names:
                    key = os.path.relpath(os.path.join(directory, name), base)
                    if key.startswith(prefix):
                        keys.append(key)
            body = ['<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">']
            body.append("<IsTruncated>false</IsTruncated>")
            for key in sorted(keys):
                body.append(f"<Contents><Key>{escape(key)}</Key><LastModified>2026-12-20T00:00:00.000Z</LastModified></Contents>")
            body.append("</ListBucketResult>")
            self._send(200, "".join(body).encode())
            return
        target = os.path.join(ROOT, path.lstrip("/"))
        if not os.path.isfile(target):
            self._send(404, b"<Error><Code>NoSuchKey</Code></Error>")
            return
        with open(target, "rb") as handle:
            self._send(200, handle.read())

    def do_DELETE(self) -> None:  # noqa: N802
        path, _ = self._path()
        target = os.path.join(ROOT, path.lstrip("/"))
        if os.path.isfile(target):
            os.unlink(target)
        self._send(204)

    def do_HEAD(self) -> None:  # noqa: N802
        path, _ = self._path()
        self._send(200 if os.path.isfile(os.path.join(ROOT, path.lstrip("/"))) else 404)


def main() -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[2], sys.argv[3])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
