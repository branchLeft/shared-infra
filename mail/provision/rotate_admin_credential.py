#!/usr/bin/env python3
"""Rotates the Stalwart admin password via x:AccountPassword/set and
verifies the swap (old credential dead, new one live) without ever
printing either value -- run this any time the admin credential in
STALWART_CREDENTIALS_PATH needs rotating (compromise, routine hygiene,
handover). Not part of run-all.sh: rotation is a deliberate one-off
action, not a state to reconcile towards on every re-run.

Usage: python3 rotate_admin_credential.py
Prints only a final ROTATED / RECOVERED / FAILED status line -- never a
secret value, on success or failure. RECOVERED means an earlier run's staged
secret (the `<credentials>.pending` sidecar) turned out to be the live one and
was promoted into the credentials file without a second rotation. A malformed
sidecar ends in FAILED with the sidecar left in place and the server untouched.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sys
import tempfile
import urllib.error
import urllib.request

BASE_URL = os.environ.get("STALWART_BASE_URL", "http://127.0.0.1:8080")
CREDENTIALS_PATH = os.environ.get(
    "STALWART_CREDENTIALS_PATH", "/root/.stalwart-admin-credentials"
)


def _write_credential_atomic(path: str, contents: str) -> None:
    """Writes `contents` to `path` atomically at mode 600, mirroring
    render_shim_env.py's write_env_file_atomic: a temp file in the same
    directory (so the final os.replace is same-filesystem, hence atomic),
    created via mkstemp -- which is already mode 600 from the moment it
    exists, never briefly at whatever mode `path` happened to carry before
    -- explicitly re-asserted here anyway so that guarantee doesn't
    silently depend on mkstemp's default.
    """
    directory = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".stalwart-admin-credentials.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(contents)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise


def _request(method: str, path: str, auth: tuple[str, str], body: bytes | None = None):
    req = urllib.request.Request(f"{BASE_URL}{path}", data=body, method=method)
    token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read())


def _jmap_call(auth: tuple[str, str], method: str, args: dict) -> dict:
    body = json.dumps(
        {"using": ["urn:ietf:params:jmap:core"], "methodCalls": [[method, args, "0"]]}
    ).encode()
    response = _request("POST", "/jmap", auth, body)
    name, result, _ = response["methodResponses"][0]
    if name == "error":
        raise RuntimeError(f"{method} failed: {result}")
    return result


def _can_authenticate(auth: tuple[str, str]) -> bool:
    try:
        _request("GET", "/api/account", auth)
        return True
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            return False
        raise


def _pending_path() -> str:
    """The write-ahead sidecar: the new secret, staged at 0600 before the
    rotation call so a fault after the server changes its password never
    leaves the new secret only in memory."""
    return CREDENTIALS_PATH + ".pending"


def _probe(auth: tuple[str, str]) -> bool | None:
    """True or False when the server answers; None when it cannot be asked
    (a timeout, reset or refused connection). None fails closed."""
    try:
        return _can_authenticate(auth)
    except OSError:
        return None


class _MalformedPending(Exception):
    """The sidecar exists but is not `username:secret`. Carries no content:
    the file may hold the only copy of the live secret."""


def _read_pending() -> tuple[str, str] | None:
    try:
        with open(_pending_path(), encoding="utf-8") as f:
            text = f.read().strip()
    except FileNotFoundError:
        return None
    except UnicodeDecodeError:
        raise _MalformedPending() from None
    username, sep, secret = text.partition(":")
    if not sep or not username or not secret:
        raise _MalformedPending()
    return username, secret


def _remove_pending() -> None:
    try:
        os.unlink(_pending_path())
    except FileNotFoundError:
        pass


def main() -> int:
    with open(CREDENTIALS_PATH, encoding="utf-8") as f:
        username, old_secret = f.read().strip().split(":", 1)
    old_auth = (username, old_secret)

    # A sidecar from an earlier run: if its secret authenticates, that run's
    # rotation reached the server and only the file write was lost -- promote
    # it. If it does not, the rotation never applied: discard it.
    try:
        pending = _read_pending()
    except _MalformedPending:
        print(
            f"FAILED: staged credential file {_pending_path()} is malformed -- "
            "nothing rotated, staged file kept; do not delete it, inspect it by hand"
        )
        return 1
    if pending is not None:
        pending_probe = _probe(pending)
        if pending_probe is None:
            print("FAILED: staged credential could not be verified -- nothing rotated, staged file kept")
            return 1
        if pending_probe:
            _write_credential_atomic(CREDENTIALS_PATH, f"{pending[0]}:{pending[1]}\n")
            _remove_pending()
            print(f"RECOVERED: staged credential was live, promoted into {CREDENTIALS_PATH} (mode 600)")
            return 0
        _remove_pending()

    old_probe = _probe(old_auth)
    if old_probe is None:
        print("FAILED: could not verify current credential -- nothing rotated")
        return 1
    if not old_probe:
        print("FAILED: current credential in file does not authenticate -- nothing rotated")
        return 1

    new_secret = secrets.token_urlsafe(24)
    new_auth = (username, new_secret)

    # Stage the new secret durably before the server is asked to change it.
    _write_credential_atomic(_pending_path(), f"{username}:{new_secret}\n")

    # `currentSecret` is required even though the caller is already
    # authenticated via basic auth as this same account -- Stalwart treats
    # a password change as needing proof of the current password
    # regardless, not just a valid session (confirmed: omitting it returns
    # a "forbidden" x:AccountPassword/set response, not a silent no-op).
    result = _jmap_call(
        old_auth,
        "x:AccountPassword/set",
        {"update": {"singleton": {"secret": new_secret, "currentSecret": old_secret}}},
    )
    if "singleton" not in result.get("updated", {}):
        _remove_pending()
        print(f"FAILED: x:AccountPassword/set did not report the update as applied: {result.get('notUpdated')}")
        return 1

    # Verify the swap actually took effect before touching the credentials
    # file -- a false "success" response with no real change would
    # otherwise leave the file pointing at a dead password. An unanswered
    # probe keeps the staged file: the rotation may have applied.
    new_works = _probe(new_auth)
    old_dead = _probe(old_auth)
    if new_works is None or old_dead is None:
        print(
            "FAILED: rotation call succeeded but could not be verified "
            f"-- credentials file left unchanged, staged file kept at {_pending_path()} (mode 600) for the next run"
        )
        return 1
    if not (new_works and not old_dead):
        print(
            "FAILED: rotation call succeeded but verification did not "
            f"(new credential works: {new_works}, old credential dead: {not old_dead}) "
            "-- credentials file left unchanged, investigate before retrying"
        )
        return 1

    _write_credential_atomic(CREDENTIALS_PATH, f"{username}:{new_secret}\n")
    _remove_pending()

    print(f"ROTATED: new credential verified live, old credential verified dead, {CREDENTIALS_PATH} updated (mode 600)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
