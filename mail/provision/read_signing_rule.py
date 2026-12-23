#!/usr/bin/python3 -I
"""Reports the signing rule and the sender rule on Stalwart. Read-only.
See read_signing_rule.md.
"""

from __future__ import annotations

import base64
import json
import re
import sys
import urllib.error
import urllib.request
from typing import Any

BASE_URL = "http://127.0.0.1:8080"
CREDENTIALS_PATH = "/root/.stalwart-admin-credentials"

# Every method this script sends. Each name must end in "/get"; assert_read_only
# refuses anything else before a byte is sent.
READ_CALLS: list[list[Any]] = [
    [
        "x:SenderAuth/get",
        {"ids": ["singleton"], "properties": ["dkimSignDomain"]},
        "signing",
    ],
    [
        "x:MtaStageMail/get",
        {"ids": ["singleton"], "properties": ["isSenderAllowed"]},
        "sender",
    ],
]

# Stalwart v0.16.17's shipped values. Compared structurally with what the server
# returns; a rule that differs is printed branch by branch.
SHIPPED_SIGNING_RULE: dict[str, Any] = {
    "else": "false",
    "match": {
        "0": {
            "if": "is_local_domain(sender_domain) && !is_empty(authenticated_as)",
            "then": "sender_domain",
        }
    },
}
# A copy of DEFAULT_IS_SENDER_ALLOWED in provision_collector_submission_credential.py.
# This file is piped over ssh, so it cannot import that module; a test checks the copy.
SHIPPED_SENDER_RULE = (
    "!is_empty(authenticated_as) || !key_exists('spam-block', sender_domain)"
)
# A copy of what build_is_sender_allowed() builds for the collector's own account
# and its one sending domain. A test checks the copy against the module.
OUR_SENDER_RULE: dict[str, Any] = {
    "match": {
        "0": {
            "if": "authenticated_as == 'collector@trypublicpress.co.uk'",
            "then": "sender_domain == 'trypublicpress.co.uk'",
        }
    },
    "else": SHIPPED_SENDER_RULE,
}
COLLECTOR_ADDRESS = "collector@trypublicpress.co.uk"

MAX_EXPRESSION_CHARS = 500
_PRINTABLE_ASCII = re.compile(r"[ -~]*")
_DIGITS = re.compile(r"[0-9]{1,4}")
# A string in the rule's text, and what a plain address is. Only a string that is one
# plain address and nothing else is replaced. Any other @ stays, and that expression
# is refused whole, so no part of an address is printed.
_STRING = re.compile(r"'[^']*'|\"[^\"]*\"")
_ADDRESS = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+")

# The JMAP error names this report may repeat. Any other text is the server's own words.
KNOWN_ERROR_TYPES = frozenset(
    {
        "accountNotFound",
        "accountNotSupportedByMethod",
        "forbidden",
        "invalidArguments",
        "requestTooLarge",
        "serverFail",
        "serverUnavailable",
        "unknownMethod",
    }
)


class ReadError(Exception):
    """A failure whose message is safe to print: it names no credential and no response body."""


def _load_credentials() -> tuple[str, str]:
    try:
        with open(CREDENTIALS_PATH, encoding="utf-8") as f:
            raw = f.read().strip()
    except OSError:
        raise ReadError("the admin credential file is missing or unreadable") from None
    if ":" not in raw:
        raise ReadError("the admin credential file is malformed")
    username, secret = raw.split(":", 1)
    if not username or not secret:
        raise ReadError("the admin credential file is malformed")
    return username, secret


def assert_read_only(calls: list[list[Any]]) -> None:
    for call in calls:
        method = call[0]
        if not isinstance(method, str) or not method.endswith("/get"):
            raise ReadError("refusing to send a method that is not a read")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is a failure: following one would send the credential to another address."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _build_opener() -> urllib.request.OpenerDirector:
    # An empty ProxyHandler: http_proxy and HTTP_PROXY in the environment are
    # ignored, so the loopback call never leaves the host by a proxy.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _token(auth: tuple[str, str]) -> str:
    return base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()


def _jmap(auth: tuple[str, str], calls: list[list[Any]]) -> list[list[Any]]:
    assert_read_only(calls)
    body = json.dumps(
        {"using": ["urn:ietf:params:jmap:core"], "methodCalls": calls}
    ).encode()
    req = urllib.request.Request(f"{BASE_URL}/jmap", data=body, method="POST")
    req.add_header("Authorization", f"Basic {_token(auth)}")
    req.add_header("Content-Type", "application/json")
    with _build_opener().open(req, timeout=30) as resp:
        payload = json.loads(resp.read())
    return payload["methodResponses"]


def _shape_error() -> ReadError:
    return ReadError("the Stalwart API answered with an unexpected shape")


def _results(responses: list[list[Any]]) -> dict[str, dict[str, Any]]:
    expected = {call[2]: call[0] for call in READ_CALLS}
    results: dict[str, dict[str, Any]] = {}
    for method, result, call_id in responses:
        if method == "error":
            kind = result.get("type") if isinstance(result, dict) else None
            safe = kind if isinstance(kind, str) and kind in KNOWN_ERROR_TYPES else "unknown"
            raise ReadError(f"the Stalwart API refused the read ({safe})")
        if expected.get(call_id) != method or not isinstance(result, dict):
            raise _shape_error()
        results[call_id] = result
    if set(results) != set(expected):
        raise ReadError("the Stalwart API did not answer every read")
    return results


def _singleton(result: dict[str, Any], name: str) -> dict[str, Any]:
    items = result.get("list")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise _shape_error()
    if not items:
        raise ReadError(f"the Stalwart API returned no singleton for {name}")
    return items[0]


def _property(result: dict[str, Any], name: str, key: str) -> Any:
    item = _singleton(result, name)
    if key not in item:
        raise ReadError(f"the Stalwart API did not return {key}")
    return item[key]


def _rule_parts(value: Any) -> tuple[list[tuple[Any, Any]], Any]:
    """A rule as (branches in order, else). A plain string is a rule with no branches.
    A missing or null match is no branches; a null else is kept as None."""
    if value is None or isinstance(value, str):
        return [], value
    if not isinstance(value, dict):
        raise _shape_error()
    match = value.get("match")
    if match is None:
        match = {}
    if not isinstance(match, dict) or not all(
        isinstance(key, str) and _DIGITS.fullmatch(key) for key in match
    ):
        raise _shape_error()
    branches: list[tuple[str, str]] = []
    for key in sorted(match, key=int):
        branch = match[key]
        if not isinstance(branch, dict):
            raise _shape_error()
        condition, outcome = branch.get("if"), branch.get("then")
        if not isinstance(condition, str) or not isinstance(outcome, str):
            raise _shape_error()
        branches.append((condition, outcome))
    else_ = value.get("else")
    if else_ is not None and not isinstance(else_, str):
        raise _shape_error()
    return branches, else_


def _hide_addresses(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        quote, inner = match.group(0)[0], match.group(0)[1:-1]
        if not _ADDRESS.fullmatch(inner):
            return match.group(0)
        name = "<our collector>" if inner == COLLECTOR_ADDRESS else "<an account>"
        return f"{quote}{name}{quote}"

    return _STRING.sub(replace, text)


def _expression(text: str | None) -> str:
    if text is None:
        return "(not set)"
    if len(text) > MAX_EXPRESSION_CHARS or not _PRINTABLE_ASCII.fullmatch(text):
        return "(not printable)"
    hidden = _hide_addresses(text)
    if "@" in hidden:
        return "(not printable)"
    return hidden


def rule_lines(label: str, value: Any, shipped: Any, ours: Any = None) -> list[str]:
    """Pure: 'shipped', or the collector's own rule, or 'not shipped' with each branch and the else."""
    parts = _rule_parts(value)
    if parts == _rule_parts(shipped):
        return [f"{label}: shipped"]
    if ours is not None and parts == _rule_parts(ours):
        return [f"{label}: ours (trypublicpress.co.uk only)"]
    branches, else_ = parts
    lines = [f"{label}: not shipped"]
    lines += [
        f"{label} branch: if {_expression(condition)} then {_expression(outcome)}"
        for condition, outcome in branches
    ]
    lines.append(f"{label} else: {_expression(else_)}")
    return lines


def build_lines(results: dict[str, dict[str, Any]]) -> list[str]:
    """Pure: the signing rule lines, then the sender rule lines."""
    signing_value = _property(results["signing"], "SenderAuth", "dkimSignDomain")
    sender_value = _property(results["sender"], "MtaStageMail", "isSenderAllowed")
    return rule_lines("signing rule", signing_value, SHIPPED_SIGNING_RULE) + rule_lines(
        "sender rule", sender_value, SHIPPED_SENDER_RULE, OUR_SENDER_RULE
    )


def refuse_credential(lines: list[str], auth: tuple[str, str]) -> None:
    """The server's answer never holds the credential. If it does, nothing is printed."""
    text = "\n".join(lines)
    if auth[1] in text or _token(auth) in text:
        raise ReadError("the answer held the admin credential, nothing printed")


def main() -> int:
    try:
        auth = _load_credentials()
        results = _results(_jmap(auth, READ_CALLS))
        lines = build_lines(results)
        refuse_credential(lines, auth)
    except ReadError as exc:
        print(f"read_signing_rule: {exc}", file=sys.stderr)
        return 1
    except urllib.error.HTTPError as exc:
        print(
            f"read_signing_rule: the Stalwart API answered HTTP {exc.code}",
            file=sys.stderr,
        )
        return 1
    except urllib.error.URLError:
        print(
            "read_signing_rule: could not reach the Stalwart API on loopback",
            file=sys.stderr,
        )
        return 1
    except Exception as exc:  # noqa: BLE001 - a traceback could carry the URL or a response body
        print(
            f"read_signing_rule: unexpected {type(exc).__name__}, nothing printed",
            file=sys.stderr,
        )
        return 1
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
