"""Reads the probe project's roles with the probe's own OVHcloud credential.
See probe_preflight.comments.md, block 1. Nothing is created: it is a read.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path

TOKEN_URL = "https://www.ovh.com/auth/oauth2/token"
API_BASES: Mapping[str, str] = {"ovh-eu": "https://eu.api.ovh.com/v1"}
PROJECT_ID = re.compile(r"[0-9a-f]{32}")
OAUTH_ERROR_CODE = re.compile(r"[a-z_]{1,40}")
TIMEOUT_SECONDS = 20
# The one declaration of the role in stack.ts. Read from there, so no second copy can drift.
KEY_NAME = re.compile(r"[A-Za-z_]{1,40}")
STACK_ROLE = re.compile(r"^export const OBJECT_STORE_ROLE = '([A-Za-z_]+)';", re.MULTILINE)

# (method, url, headers, body) -> (HTTP status, body text). Raises OSError when
# no answer came at all. The body is read only to find the token, or the error
# code of a refused token request.
Send = Callable[[str, str, Mapping[str, str], bytes | None], tuple[int, str]]

_HINTS = {
    403: "The OAuth client may not read roles on this project.",
    404: "This project id is not reachable with this client.",
}


class PreflightError(Exception):
    """A plain-words reason the probe must not start. It never holds a secret."""


def urllib_send(
    method: str, url: str, headers: Mapping[str, str], body: bytes | None
) -> tuple[int, str]:
    request = urllib.request.Request(
        url, data=body, headers=dict(headers), method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as answer:
            return answer.status, answer.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _token(body: str) -> str:
    try:
        parsed = json.loads(body)
    except ValueError as exc:
        raise PreflightError("OVHcloud's token answer was not JSON") from exc
    token = parsed.get("access_token") if isinstance(parsed, dict) else None
    if not isinstance(token, str) or not token:
        raise PreflightError("OVHcloud's token answer held no access token")
    return token


def _refusal_code(body: str) -> str:
    """The OAuth error code of a refused token request, in brackets, or nothing.
    Only a plain lower-case code is repeated, never the rest of the answer."""
    try:
        parsed = json.loads(body)
    except ValueError:
        return ""
    code = parsed.get("error") if isinstance(parsed, dict) else None
    if not isinstance(code, str) or not OAUTH_ERROR_CODE.fullmatch(code):
        return ""
    return f" ({code})"


def read_stack_role(stack_ts: Path) -> str:
    """The role name the stack asks for, from its one declaration in stack.ts."""
    try:
        source = stack_ts.read_text(encoding="utf-8")
    except OSError as exc:
        raise PreflightError(f"cannot read {stack_ts.name}: {type(exc).__name__}") from exc
    found = STACK_ROLE.findall(source)
    if len(found) != 1:
        raise PreflightError(f"{stack_ts.name} must declare OBJECT_STORE_ROLE exactly once")
    return found[0]


def _listed_roles(body: str) -> list[str]:
    """The role names in cloud.role.Roles, the published answer of GET .../role:
    {"roles": [{"name": ...}], "services": [...]}. Any other shape is refused, and the
    refusal names the shape by type and top-level key only, never a value."""
    try:
        parsed = json.loads(body)
    except ValueError as exc:
        raise PreflightError("OVHcloud's role answer was not JSON") from exc
    roles = parsed.get("roles") if isinstance(parsed, dict) else None
    if not isinstance(roles, list):
        raise PreflightError(f"OVHcloud's role answer was not the expected shape: {_shape(parsed)}")
    names: list[str] = []
    for item in roles:
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name:
            raise PreflightError(
                f"OVHcloud's role answer held an entry without a name: {_shape(item)}"
            )
        names.append(name)
    return names


def _shape(value: object) -> str:
    """The JSON type, and for an object its key names. Never a value."""
    if isinstance(value, dict):
        keys = [key for key in value if isinstance(key, str) and KEY_NAME.fullmatch(key)]
        return f"object with keys {sorted(keys)}"
    return type(value).__name__


def check_role_read(
    send: Send, environ: Mapping[str, str], required_role: str
) -> None:
    """Raises PreflightError unless the credential can read the project's roles and
    the role the stack asks for is one of them. Nothing is created either way."""
    endpoint = environ.get("OVH_ENDPOINT", "")
    base = API_BASES.get(endpoint)
    if base is None:
        raise PreflightError(f"the OVH endpoint {endpoint!r} is not one the probe knows")
    project = environ.get("OVH_CLOUD_PROJECT_SERVICE", "")
    if not PROJECT_ID.fullmatch(project):
        raise PreflightError("the probe project id is not a 32-character hex id")
    client_id = environ.get("OVH_CLIENT_ID", "")
    client_secret = environ.get("OVH_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        raise PreflightError("the OVHcloud client id or secret is not set in this step")

    form = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            # OVHcloud's documented request and its Go and Python clients send it.
            "scope": "all",
        }
    ).encode("ascii")
    try:
        status, body = send(
            "POST",
            TOKEN_URL,
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            form,
        )
    except OSError as exc:
        raise PreflightError(
            f"could not reach OVHcloud for a token: {type(exc).__name__}"
        ) from exc
    if status != 200:
        raise PreflightError(
            f"this credential cannot get an access token: {status}{_refusal_code(body)}"
        )
    token = _token(body)

    path = f"/cloud/project/{project}/role"
    try:
        status, roles_body = send(
            "GET",
            f"{base}{path}",
            {"Authorization": f"Bearer {token}", "Accept": "application/json"},
            None,
        )
    except OSError as exc:
        raise PreflightError(
            f"could not reach OVHcloud to read project roles: {type(exc).__name__}"
        ) from exc
    if status == 200:
        listed = _listed_roles(roles_body)
        if required_role not in listed:
            shown = ", ".join(sorted(listed)) or "none"
            raise PreflightError(
                f"the stack asks for role {required_role!r}, which OVHcloud does not list "
                f"for this project. Roles it lists: {shown}"
            )
        return
    hint = _HINTS.get(status, "OVHcloud refused the read.")
    raise PreflightError(
        f"this credential cannot read project roles: {status} (GET {path}). {hint}"
    )
