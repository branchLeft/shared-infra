"""A stand-in for Stalwart's admin API on 127.0.0.1:8080, for the role's container test only.

It keeps objects by kind and id in one JSON file, answers every JMAP method call in a request
in order, and logs each call, so a test can count calls and see any write. While the file `fail`
exists it answers every request with a 500 whose body is that file's text. While the file
`bootstrap` exists its account answer holds the permission that only a server in bootstrap mode
gives, as the real one does for the temporary account. A created DKIM key is answered with its
public half, active, and never with its private half; the private half is kept in a file the
test reads, so a test can look for it in the output and the log.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

HOME = "/var/tmp/stand-in"
STATE = f"{HOME}/state.json"
CALLS = f"{HOME}/calls.jsonl"
FAIL = f"{HOME}/fail"
BOOTSTRAP = f"{HOME}/bootstrap"
SECRET = f"{HOME}/secret"
SENT_KEY = f"{HOME}/sent-key"

# The public half every created DKIM key is answered with: a fixed throwaway, not a key.
THROWAWAY_PUBLIC_KEY = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyHE2D0GDrHJ/7lX0qIhpjijWRDQW8KCpGCIRzxXcv8UGaXl3YGS6fC0wSa/QZIm+FohDlPyoDUdkPCq5TQ+cMa0iikQXgwZ0CVDn1mS1x5dc7ESc09HqvLLG1fiRqiqsVtg+R9hKP1kwK72yUpu6s+OzP1yNy7F0dXpfStCpkXEI/MTGpRRcpUeVpZqAcVq4w5s+0v+YaRRoKQBJdIFnvApVoEytxTlMkZ1P86v5t5HQVbt4guX4WqT4UX1fLSnVkITS/vkIGhbmkifTsxqOUFjp4Fi3z5yIUgPqpD7ESTRZ6QYPXnx6mHl4/0JF0OASHIvtRkeTj1da50MM3av9gwIDAQAB"  # a public key made for this test; its private half was discarded


def read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read().strip()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        return

    def send(self, code: int, body: object) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log(self, method: str, jmap: str) -> None:
        with open(CALLS, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"method": method, "path": self.path, "jmap": jmap}) + "\n")

    def do_GET(self) -> None:
        self.log("GET", "")
        if os.path.exists(FAIL):
            self.send(500, {"error": read(FAIL)})
            return
        self.send(200, {"permissions": ["sysBootstrapUpdate"] if os.path.exists(BOOTSTRAP) else []})

    def do_POST(self) -> None:
        calls = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["methodCalls"]
        if os.path.exists(FAIL):
            # The first call is the one a failing API refuses; nothing after it is reached.
            self.log("POST", calls[0][0])
            self.send(500, {"error": read(FAIL)})
            return
        state: dict[str, Any] = json.load(open(STATE, encoding="utf-8")) if os.path.exists(STATE) else {}
        refs: dict[str, str] = {}
        responses = []
        for name, args, tag in calls:
            self.log("POST", name)
            responses.append(self.answer(name, args, tag, state, refs))
        with open(STATE, "w", encoding="utf-8") as handle:
            json.dump(state, handle)
        self.send(200, {"methodResponses": responses})

    def answer(
        self, name: str, args: dict[str, Any], tag: str, state: dict[str, Any], refs: dict[str, str]
    ) -> list[Any]:
        kind, operation = name[2:].split("/")
        objects: dict[str, dict[str, Any]] = state.setdefault(kind, {})
        result: dict[str, Any] = {}
        if operation == "get":
            if args.get("ids") == ["singleton"]:
                objects.setdefault("singleton", {"id": "singleton"})
            found = [objects[i] for i in args["ids"] if i in objects] if "ids" in args else list(objects.values())
            account = args.get("accountId")
            result = {"list": [o for o in found if account is None or o.get("accountId") == account]}
        else:
            created: dict[str, Any] = {}
            updated: dict[str, Any] = {}
            for key, new in args.get("create", {}).items():
                identifier = f"{kind}{len(objects) + 1}"
                stored = {**new, "id": identifier, "accountId": args.get("accountId")}
                if str(stored.get("domainId", "")).startswith("#"):
                    stored["domainId"] = refs[stored["domainId"][1:]]
                refs[key] = identifier
                if kind == "DkimSignature":
                    private = stored.pop("privateKey", {})
                    with open(SENT_KEY, "w", encoding="utf-8") as handle:
                        handle.write(private.get("secret", ""))
                    os.chmod(SENT_KEY, 0o600)
                    stored["stage"] = "active"
                    stored["publicKey"] = THROWAWAY_PUBLIC_KEY
                objects[identifier] = stored
                created[key] = {"id": identifier}
                if kind == "AppPassword":
                    created[key]["secret"] = read(SECRET)
            for identifier, patch in args.get("update", {}).items():
                objects.setdefault(identifier, {"id": identifier}).update(patch)
                updated[identifier] = {}
            result = {"created": created, "updated": updated}
        return [name, result, tag]


HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
