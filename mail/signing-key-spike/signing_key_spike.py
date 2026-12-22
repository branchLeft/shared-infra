#!/usr/bin/env python3
"""Throwaway lab: does Stalwart v0.16.17 sign mail from a sub-name of a sending domain with that domain's one DKIM key?

The lab is a private Docker network marked --internal (no route out), one Stalwart container
at the version pinned in mail/provision/docker-compose.yml, and one SMTP sink that keeps the
raw bytes of every message it accepts. The program writes its settings over Stalwart's own
JMAP admin API, submits messages as an app-password account, and checks every signature with
the verifier in this file (standard library only; the public key is taken from the key the
program generated, since the lab has no DNS). Nothing here touches a real server, DNS or account.

Run the live lab only with SIGNSPIKE_DOCKER=1. The pure functions are what the unit tests pin.
See README.md for the question, the settings and the results.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import os
import re
import shutil
import smtplib
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from collections.abc import Mapping, Sequence
from email.utils import formatdate
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
COMPOSE_FILE = HERE.parent / "provision" / "docker-compose.yml"

# The Stalwart image is read from the compose file that production uses, so the lab cannot drift.
PYTHON_IMAGE = (
    "python:3.12-alpine@sha256:e064671ca452259bab50e8e2c7bd896e39e9a343bb06ca25234adf6fe18d0fc7"
)
ALLOWED_SOCKET_SUFFIXES = (
    "/.docker/run/docker.sock",
    "/.docker/desktop/docker.sock",
    "/var/run/docker.sock",
)

NETWORK = "signspike-net"
SUBNET = "10.88.0.0/24"
STALWART_NAME = "signspike-stalwart"
STALWART_IP = "10.88.0.10"
SINK_NAME = "signspike-sink"
SINK_IP = "10.88.0.50"
SINK_PORT = 2525
SUBMISSION_PORT = 465
HOSTNAME = "mx.signspike.test"

SITES = "sites.example.test"
OTHER = "other.test"
SELECTOR = "bl"
SUBMIT_LOCAL = "submit"
SUBMIT_USER = f"{SUBMIT_LOCAL}@{SITES}"
OUTSIDE_ACCOUNT = f"hello@{OTHER}"
RCPT = "rcpt@sink.signspike.test"
MIN_FREE_GIB = 15

# The sender rule for question B: one expression, one account, any name under SITES.
SENDER_RULE = f"sender_domain == '{SITES}' || ends_with(sender_domain, '.{SITES}')"
SENDER_RULE_SHIPPED = "!is_empty(authenticated_as) || !key_exists('spam-block', sender_domain)"
# The domain that signs: the sites key signs only names under SITES (question C control).
SIGN_RULE_ANY = f"'{SITES}'"

SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")

PROVEN = "PROVEN"
DISPROVEN = "DISPROVEN"
NOT_SETTLED = "NOT SETTLED"


class RefusedError(Exception):
    """A guard or a server answer stopped the run before it touched anything else."""


# --- Pinned inputs ------------------------------------------------------------------


def pinned_stalwart_image(compose_text: str) -> str:
    """Return the image reference of the stalwart service in docker-compose.yml."""
    match = re.search(r"^\s*image:\s*(stalwartlabs/stalwart:\S+)\s*$", compose_text, re.MULTILINE)
    if match is None:
        message = "no stalwartlabs/stalwart image line in the compose file"
        raise RefusedError(message)
    return match.group(1)


# --- Pure: the sender rules and settings ---------------------------------------------


def stage_mail_is_sender_allowed(account: str, rule: str) -> dict[str, Any]:
    """The MtaStageMail.isSenderAllowed expression: `rule` for `account`, the shipped default otherwise."""
    return {
        "match": {"0": {"if": f"authenticated_as == '{account}'", "then": rule}},
        "else": SENDER_RULE_SHIPPED,
    }


def stage_auth_must_match_sender(account: str) -> dict[str, Any]:
    """MtaStageAuth.mustMatchSender: off for `account` only, Stalwart's shipped `true` otherwise."""
    return {
        "match": {"0": {"if": f"authenticated_as == '{account}'", "then": "false"}},
        "else": "true",
    }


def outbound_route_rule() -> dict[str, Any]:
    """MtaOutboundStrategy.route: local for local recipients, the lab relay for everything else."""
    return {
        "match": {"0": {"if": "is_local_domain(rcpt_domain)", "then": "'local'"}},
        "else": "'relay'",
    }


def relay_route() -> dict[str, Any]:
    """The Relay route to the sink: plain SMTP, as the source-IP spike used."""
    return {
        "@type": "Relay",
        "name": "relay",
        "address": SINK_IP,
        "port": SINK_PORT,
        "protocol": "smtp",
        "implicitTls": False,
        "allowInvalidCerts": True,
    }


def app_password_create(description: str) -> dict[str, Any]:
    """An app password that may authenticate and send, and nothing else (the collector's shape)."""
    return {
        "description": description,
        "permissions": {
            "@type": "Replace",
            "permissions": {"authenticate": True, "emailSend": True},
        },
    }


# --- Pure: DER and the RSA public key ----------------------------------------------------


def _der_read(data: bytes, pos: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end) of the TLV at `pos`."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    return tag, pos, pos + length


def parse_rsa_spki(der: bytes) -> tuple[int, int]:
    """Return (modulus, exponent) from a DER SubjectPublicKeyInfo for an RSA key."""
    tag, start, _ = _der_read(der, 0)
    if tag != 0x30:
        message = "not a SubjectPublicKeyInfo SEQUENCE"
        raise ValueError(message)
    _, _, alg_end = _der_read(der, start)
    bit_tag, bit_start, bit_end = _der_read(der, alg_end)
    if bit_tag != 0x03:
        message = "no BIT STRING holding the key"
        raise ValueError(message)
    inner = der[bit_start + 1 : bit_end]
    seq_tag, seq_start, _ = _der_read(inner, 0)
    if seq_tag != 0x30:
        message = "the RSA key is not a SEQUENCE"
        raise ValueError(message)
    _, n_start, n_end = _der_read(inner, seq_start)
    _, e_start, e_end = _der_read(inner, n_end)
    return int.from_bytes(inner[n_start:n_end], "big"), int.from_bytes(inner[e_start:e_end], "big")


def rsa_pkcs1_sha256_verify(modulus: int, exponent: int, message: bytes, signature: bytes) -> bool:
    """RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 section 8.2.2)."""
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    value = int.from_bytes(signature, "big")
    if value >= modulus:
        return False
    recovered = pow(value, exponent, modulus).to_bytes(size, "big")
    digest_info = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    padding = size - len(digest_info) - 3
    expected = b"\x00\x01" + b"\xff" * padding + b"\x00" + digest_info
    return recovered == expected


# --- Pure: RFC 6376 relaxed canonicalisation and the verifier ----------------------------------


def split_message(raw: str) -> tuple[list[tuple[str, str]], str]:
    """Return ([(name, raw value after the colon)], body) from a message held as latin-1 text."""
    head, separator, body = raw.partition("\r\n\r\n")
    if not separator:
        message = "no blank line between the headers and the body"
        raise ValueError(message)
    headers: list[tuple[str, str]] = []
    for field in re.split(r"\r\n(?=[^ \t])", head):
        name, colon, value = field.partition(":")
        if not colon:
            message = f"a header line has no colon: {field[:40]!r}"
            raise ValueError(message)
        headers.append((name, value))
    return headers, body


def relaxed_header(name: str, raw_value: str) -> str:
    """One header in relaxed form, without a line ending (RFC 6376 section 3.4.2)."""
    unfolded = re.sub(r"\r\n(?=[ \t])", "", raw_value)
    collapsed = re.sub(r"[ \t]+", " ", unfolded).strip(" \t")
    return f"{name.strip().lower()}:{collapsed}"


def relaxed_body(body: str) -> bytes:
    """The body in relaxed form (RFC 6376 section 3.4.4); an empty body is one CRLF."""
    lines = [re.sub(r"[ \t]+", " ", line).rstrip(" \t") for line in body.split("\r\n")]
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return b"\r\n"
    return ("\r\n".join(lines) + "\r\n").encode("latin-1")


def parse_tags(value: str) -> dict[str, str]:
    """The tag=value pairs of a DKIM-Signature value; whitespace inside a value is removed."""
    tags: dict[str, str] = {}
    for item in value.split(";"):
        key, equals, tag_value = item.partition("=")
        if equals:
            tags[key.strip()] = re.sub(r"\s", "", tag_value)
    return tags


@dataclasses.dataclass(frozen=True)
class Verification:
    """What the verifier concluded about one DKIM-Signature header."""

    status: str  # "PASS", "FAIL", or "NOT CHECKED"
    domain: str
    selector: str
    reason: str


def verify_signature(raw: str, key: tuple[int, int], key_domain: str, key_selector: str) -> list[Verification]:
    """Check every DKIM-Signature in `raw` against the one key we hold (for key_domain and key_selector)."""
    headers, body = split_message(raw)
    results: list[Verification] = []
    for index, (name, value) in enumerate(headers):
        if name.strip().lower() != "dkim-signature":
            continue
        tags = parse_tags(value)
        domain = tags.get("d", "")
        selector = tags.get("s", "")
        if tags.get("a") != "rsa-sha256" or tags.get("c", "simple/simple") != "relaxed/relaxed":
            results.append(Verification("NOT CHECKED", domain, selector, "algorithm or canonicalisation not relaxed/relaxed RSA-SHA256"))
            continue
        if (domain, selector) != (key_domain, key_selector):
            results.append(Verification("NOT CHECKED", domain, selector, "signed for a key this lab does not hold"))
            continue
        body_hash = base64.b64encode(hashlib.sha256(relaxed_body(body)).digest()).decode("ascii")
        if body_hash != tags.get("bh"):
            results.append(Verification("FAIL", domain, selector, "body hash does not match the body"))
            continue
        signed_input = _signed_input(headers, index, tags.get("h", ""))
        try:
            signature = base64.b64decode(tags.get("b", ""), validate=True)
        except ValueError:
            results.append(Verification("FAIL", domain, selector, "the b= tag is not base64"))
            continue
        if rsa_pkcs1_sha256_verify(key[0], key[1], signed_input.encode("latin-1"), signature):
            results.append(Verification("PASS", domain, selector, "RSA-SHA256 over the signed headers verifies"))
        else:
            results.append(Verification("FAIL", domain, selector, "the RSA signature does not verify"))
    return results


def _signed_input(headers: Sequence[tuple[str, str]], sig_index: int, signed_names: str) -> str:
    """The canonical text a DKIM signature covers: the listed headers, bottom-up, then the signature header itself."""
    used: set[int] = set()
    parts: list[str] = []
    for wanted in (item.strip().lower() for item in signed_names.split(":") if item.strip()):
        for position in range(len(headers) - 1, -1, -1):
            if position in used or position == sig_index:
                continue
            name, value = headers[position]
            if name.strip().lower() == wanted:
                used.add(position)
                parts.append(relaxed_header(name, value) + "\r\n")
                break
    name, value = headers[sig_index]
    stripped = re.sub(r"(;\s*b=)[^;]*", r"\1", value, count=1)
    parts.append(relaxed_header(name, stripped))
    return "".join(parts)


def pem_public_key(private_pem: bytes, openssl: str = "openssl") -> tuple[int, int]:
    """The RSA public key of a PEM private key, read through openssl (the key never leaves memory)."""
    with tempfile.TemporaryDirectory(prefix="signspike-") as scratch:
        key_path = Path(scratch) / "key.pem"
        key_path.write_bytes(private_pem)
        key_path.chmod(0o600)
        result = subprocess.run(
            [openssl, "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
            capture_output=True,
            check=False,
        )
    if result.returncode != 0:
        message = f"openssl could not read the public key: {result.stderr.decode('utf-8', 'replace').strip()[-200:]}"
        raise RefusedError(message)
    return parse_rsa_spki(result.stdout)


# --- Pure: judging the lab's messages ----------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Case:
    """One message the lab sends: who submits it, the envelope sender, and what we expect."""

    label: str
    account: str
    mail_from: str
    expect_accepted: bool


CASES: tuple[Case, ...] = (
    Case("control: name under the signing domain", SUBMIT_USER, f"hello@{SITES}", True),
    Case("A: a sub-name with no domain of its own", SUBMIT_USER, f"hello@alice.{SITES}", True),
    Case("B: a second sub-name, accepted by the one rule", SUBMIT_USER, f"hello@bob.{SITES}", True),
    Case("B refused: another domain (other.test)", SUBMIT_USER, f"hello@{OTHER}", False),
    Case("B refused: a domain outside sites (example.test)", SUBMIT_USER, "hello@example.test", False),
    Case("B refused: a lookalike ending in .evil.test", SUBMIT_USER, f"hello@{SITES}.evil.test", False),
    Case("C: a domain outside sites, from its own account", OUTSIDE_ACCOUNT, f"hello@{OTHER}", True),
)
# Sent only after the rule is in place: the other.test account claiming a name under sites.
BORROW = Case("borrow: other.test's account sends as a name under sites", OUTSIDE_ACCOUNT, f"hello@alice.{SITES}", False)


def judge_case(accepted: bool, reply: str, signatures: Sequence[Verification]) -> str:
    """One line for the results table: the server's reply, then what the signature says."""
    if not accepted:
        return f"refused: {reply}"
    if not signatures:
        return "accepted; no DKIM-Signature header"
    return "accepted; " + "; ".join(
        f"{item.status} d={item.domain} s={item.selector} ({item.reason})" for item in signatures
    )


def sign_domain_rule(shipped: Mapping[str, Any]) -> dict[str, Any]:
    """SenderAuth.dkimSignDomain: the sites domain for the submission account's sub-names, else the shipped rule."""
    ours = {
        "if": f"authenticated_as == '{SUBMIT_USER}' && (sender_domain == '{SITES}' || ends_with(sender_domain, '.{SITES}'))",
        "then": f"'{SITES}'",
    }
    shipped_match = dict(shipped["match"])
    ordered: dict[str, Any] = {"0": ours}
    for index, key in enumerate(sorted(shipped_match, key=int), start=1):
        ordered[str(index)] = shipped_match[key]
    return {"match": ordered, "else": shipped["else"]}


def message_id_of(raw: str) -> str:
    """The Message-ID of a raw message, without its angle brackets."""
    headers, _ = split_message(raw)
    for name, value in headers:
        if name.strip().lower() == "message-id":
            return value.strip().strip("<>")
    return ""


# --- Live: docker, JMAP, sink and submission ------------------------------------------------------


def check_docker_target(environ: Mapping[str, str], endpoint: str) -> None:
    """Refuse any engine that is not this machine's local Docker socket."""
    if environ.get("DOCKER_HOST"):
        message = "DOCKER_HOST is set; the lab runs only on the local Docker socket"
        raise RefusedError(message)
    if not endpoint.startswith("unix://") or not endpoint.endswith(ALLOWED_SOCKET_SUFFIXES):
        message = f"the Docker endpoint is not a local socket: {endpoint}"
        raise RefusedError(message)


def check_disk(path: str, minimum_gib: int) -> None:
    """Refuse to start with less than `minimum_gib` GiB free where Docker stores its images."""
    free_gib = shutil.disk_usage(path).free / (1024**3)
    if free_gib < minimum_gib:
        message = f"only {free_gib:.1f} GiB free; the lab needs {minimum_gib} GiB"
        raise RefusedError(message)


def find_rejections(response: Mapping[str, Any]) -> list[str]:
    """Every JMAP method error and every not-created, not-updated or not-destroyed entry."""
    problems: list[str] = []
    for item in response.get("methodResponses", []):
        name, body = item[0], item[1]
        if name == "error":
            problems.append(f"method error: {body}")
        if isinstance(body, dict):
            for key in ("notCreated", "notUpdated", "notDestroyed"):
                if body.get(key):
                    problems.append(f"{name} {key}: {body[key]}")
    return problems


def parse_bootstrap_password(log_text: str) -> str:
    """The one-time administrator password Stalwart prints in bootstrap mode."""
    for line in log_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("password:"):
            return stripped.split(":", 1)[1].strip()
    message = "no bootstrap password in the Stalwart log"
    raise RefusedError(message)


class Lab:
    """Drives one run: containers on a private network, every write made over JMAP."""

    def __init__(self, image: str, openssl: str = "openssl") -> None:
        self.image = image
        self.openssl = openssl
        self.admin: tuple[str, str] = ("", "")
        self.created_volumes_before: set[str] = set()
        self.log: list[str] = []

    def docker(self, args: Sequence[str], stdin: bytes | None = None, timeout: int = 120) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            ["docker", *args], input=stdin, capture_output=True, timeout=timeout, check=False
        )

    def require(self, result: subprocess.CompletedProcess[bytes], what: str) -> str:
        output = (result.stdout + result.stderr).decode("utf-8", "replace")
        if result.returncode != 0:
            message = f"{what} failed: {output.strip()[-300:]}"
            raise RefusedError(message)
        return output

    def helper(self, mode: str, payload: bytes, extra: Sequence[str] = (), timeout: int = 120) -> str:
        """Run this program in a throwaway Python container on the lab network, mode `mode`."""
        args = [
            "run", "--rm", "-i", "--network", NETWORK, *extra,
            "-v", f"{HERE}:/work:ro", PYTHON_IMAGE,
            "python3", "-I", "/work/signing_key_spike.py", mode,
        ]  # fmt: skip
        return self.require(self.docker(args, stdin=payload, timeout=timeout), f"helper {mode}")

    def jmap(self, calls: list[list[Any]]) -> list[list[Any]]:
        """One JMAP request as the admin; RefusedError when the server rejects any of it."""
        user, secret = self.admin
        payload = json.dumps({"user": user, "password": secret, "methodCalls": calls}).encode()
        response = json.loads(self.helper("jmap", payload, timeout=90))
        problems = find_rejections(response)
        if problems:
            message = "JMAP rejected: " + "; ".join(problems)
            raise RefusedError(message)
        return list(response["methodResponses"])

    def wait_for_jmap(self, seconds: int = 120) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                self.jmap([["x:Domain/get", {}, "p"]])
            except (RefusedError, json.JSONDecodeError):
                time.sleep(3)
            else:
                return
        message = "Stalwart's management API did not answer in time"
        raise RefusedError(message)

    def start(self) -> None:
        listed = self.require(self.docker(["volume", "ls", "-q"]), "list volumes")
        self.created_volumes_before = set(listed.split())
        self.require(self.docker(["network", "create", "--internal", "--subnet", SUBNET, NETWORK]), "create the lab network")
        self.require(
            self.docker(["run", "-d", "--name", STALWART_NAME, "--network", NETWORK, "--ip", STALWART_IP,
                         "-e", f"STALWART_HOSTNAME={HOSTNAME}", self.image]),
            "start Stalwart",
        )  # fmt: skip
        password = self._bootstrap_password()
        self.admin = ("admin", password)
        done = self.jmap([["x:Bootstrap/set", {"update": {"singleton": {}}}, "b"]])
        created = done[0][1]["updated"]["singleton"]
        self.admin = (created["username"], created["secret"])
        self.require(self.docker(["restart", STALWART_NAME]), "restart after bootstrap")
        self.wait_for_jmap()

    def _bootstrap_password(self) -> str:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            logs = self.docker(["logs", STALWART_NAME])
            try:
                return parse_bootstrap_password((logs.stdout + logs.stderr).decode("utf-8", "replace"))
            except RefusedError:
                time.sleep(2)
        message = "Stalwart printed no bootstrap password in 90 s"
        raise RefusedError(message)

    def configure(self) -> dict[str, Any]:
        """Write the domains, the key, the accounts and the rules. Returns the ids and the key used."""
        domains = self.jmap([["x:Domain/set", {"create": {
            "sites": {"name": SITES, "dkimManagement": {"@type": "Manual"}},
            "other": {"name": OTHER, "dkimManagement": {"@type": "Manual"}},
        }}, "d"]])
        made = domains[0][1]["created"]
        sites_id, other_id = made["sites"]["id"], made["other"]["id"]
        private_pem = subprocess.run(
            [self.openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
            capture_output=True, check=True,
        ).stdout  # fmt: skip
        key = pem_public_key(private_pem, self.openssl)
        self.jmap([["x:DkimSignature/set", {"create": {"key": {
            "@type": "Dkim1RsaSha256", "domainId": sites_id, "selector": SELECTOR,
            "privateKey": {"@type": "Text", "secret": private_pem.decode("ascii")},
        }}}, "k"]])
        accounts = self.jmap([["x:Account/set", {"create": {
            "submit": {"@type": "User", "name": SUBMIT_LOCAL, "domainId": sites_id},
            "outside": {"@type": "User", "name": "hello", "domainId": other_id},
        }}, "a"]])
        account_ids = accounts[0][1]["created"]
        passwords: dict[str, str] = {}
        for label, account_id in (("submit", account_ids["submit"]["id"]), ("outside", account_ids["outside"]["id"])):
            granted = self.jmap([["x:AppPassword/set", {"accountId": account_id, "create": {
                "s": app_password_create(f"signing-key-spike {label}")}}, "p"]])
            passwords[label] = granted[0][1]["created"]["s"]["secret"]
        self.jmap([
            ["x:MtaStageAuth/set", {"update": {"singleton": {"mustMatchSender": stage_auth_must_match_sender(SUBMIT_USER)}}}, "sa"],
            ["x:MtaStageMail/set", {"update": {"singleton": {"isSenderAllowed": stage_mail_is_sender_allowed(SUBMIT_USER, SENDER_RULE)}}}, "sm"],
            ["x:MtaRoute/set", {"create": {"relay": relay_route()}}, "r"],
            ["x:MtaOutboundStrategy/set", {"update": {"singleton": {"route": outbound_route_rule()}}}, "o"],
        ])  # fmt: skip
        tracer_id = self.jmap([["x:Tracer/get", {}, "t"]])[0][1]["list"][0]["id"]
        self.jmap([["x:Tracer/set", {"update": {tracer_id: {
            "@type": "Stdout", "ansi": False, "multiline": False, "enable": True,
            "level": "trace", "lossy": False, "events": {}, "eventsPolicy": "exclude"}}}, "l"]])
        self.require(self.docker(["restart", STALWART_NAME]), "restart to apply the rules")
        self.wait_for_jmap()
        return {"key": key, "passwords": passwords}

    def start_sink(self) -> None:
        self.require(
            self.docker(["run", "-d", "--name", SINK_NAME, "--network", NETWORK, "--ip", SINK_IP,
                         "-v", f"{HERE}:/work:ro", PYTHON_IMAGE,
                         "python3", "-I", "/work/signing_key_spike.py", "sink", "--port", str(SINK_PORT)]),
            "start the sink",
        )  # fmt: skip
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if "listening" in self.docker(["logs", SINK_NAME]).stdout.decode("utf-8", "replace"):
                return
            time.sleep(1)
        message = "the sink did not start listening"
        raise RefusedError(message)

    def read_sender_auth(self) -> dict[str, Any]:
        """The SenderAuth singleton's dkimSignDomain as this server ships it."""
        found = self.jmap([["x:SenderAuth/get", {"ids": ["singleton"]}, "g"]])[0][1]["list"][0]
        return {"dkimSignDomain": found["dkimSignDomain"]}

    def set_sign_domain(self, shipped: Mapping[str, Any]) -> dict[str, Any]:
        """Write the sites rule on SenderAuth, restart so it loads, and read back what the server stored."""
        rule = sign_domain_rule(shipped["dkimSignDomain"])
        written = self.jmap([["x:SenderAuth/set", {"update": {"singleton": {"dkimSignDomain": rule}}}, "w"]])
        if written[0][1].get("notUpdated"):
            message = f"SenderAuth refused the rule: {written[0][1]['notUpdated']}"
            raise RefusedError(message)
        self.require(self.docker(["restart", STALWART_NAME]), "restart to load the sign rule")
        self.wait_for_jmap()
        return {"dkimSignDomain": self.read_sender_auth()["dkimSignDomain"]}

    def run_phase(self, phase: str, cases: Sequence[Case], passwords: Mapping[str, str], now: str) -> list[dict[str, Any]]:
        """Submit each case once as its account. Returns one record per case: reply, Message-ID and raw text."""
        jobs: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        for case in cases:
            text, message_id = build_message(case.mail_from, now)
            label = "outside" if case.account == OUTSIDE_ACCOUNT else "submit"
            jobs.append({"label": case.label, "user": case.account, "password": passwords[label],
                         "mail_from": case.mail_from, "message": text})  # fmt: skip
            records.append({"phase": phase, "label": case.label, "mail_from": case.mail_from,
                            "message_id": message_id, "text": text})  # fmt: skip
        out = self.helper("submit", json.dumps({"host": STALWART_IP, "port": SUBMISSION_PORT, "jobs": jobs}).encode(), timeout=600)
        replies = [json.loads(line) for line in out.splitlines() if line.strip()]
        if len(replies) != len(records):
            message = f"{phase}: the helper answered {len(replies)} of {len(records)} submissions"
            raise RefusedError(message)
        for record, reply in zip(records, replies, strict=True):
            record["accepted"] = bool(reply["ok"])
            record["reply"] = reply["reply"]
        return records

    def collect(self, expected: int, seconds: int = 180) -> dict[str, str]:
        """Raw text of every message the sink has accepted, keyed by Message-ID, once `expected` arrived."""
        deadline = time.monotonic() + seconds
        found: dict[str, str] = {}
        while time.monotonic() < deadline:
            text = self.docker(["logs", SINK_NAME]).stdout.decode("utf-8", "replace")
            found = {}
            for line in text.splitlines():
                if line.startswith("{") and '"raw_b64"' in line:
                    raw = base64.b64decode(json.loads(line)["raw_b64"]).decode("latin-1")
                    found[message_id_of(raw)] = raw
            if len(found) >= expected:
                break
            time.sleep(2)
        return found

    def cleanup(self) -> list[str]:
        """Remove what this run made: its containers, its network, and any volume that did not exist before."""
        notes: list[str] = []
        for name in (STALWART_NAME, SINK_NAME):
            self.docker(["rm", "-f", "-v", name])
        self.docker(["network", "rm", NETWORK])
        listed = set(self.docker(["volume", "ls", "-q"]).stdout.decode("utf-8", "replace").split())
        for volume in sorted(listed - self.created_volumes_before):
            self.docker(["volume", "rm", volume])
            notes.append(f"removed volume {volume}")
        return notes


def build_message(mail_from: str, now: str) -> tuple[str, str]:
    """A plain message with a fresh Message-ID; returns (text, Message-ID)."""
    domain = mail_from.rsplit("@", 1)[1]
    message_id = f"{uuid.uuid4().hex}@{domain}"
    text = (
        f"From: {mail_from}\r\nTo: {RCPT}\r\nSubject: signing-key-spike\r\n"
        f"Date: {now}\r\nMessage-ID: <{message_id}>\r\n\r\n"
        "A plain test message.\r\n"
    )
    return text, message_id


def run_live(openssl: str, log_out: str = "") -> int:
    if os.environ.get("SIGNSPIKE_DOCKER") != "1":
        print("refused: set SIGNSPIKE_DOCKER=1 to run the live lab")
        return 2
    lab_probe = subprocess.run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], capture_output=True, check=False)
    check_docker_target(os.environ, lab_probe.stdout.decode().strip())
    check_disk(str(Path.home()), MIN_FREE_GIB)
    image = pinned_stalwart_image(COMPOSE_FILE.read_text(encoding="utf-8"))
    lab = Lab(image, openssl)
    key: tuple[int, int] = (0, 0)
    try:
        lab.start()
        setup = lab.configure()
        key = setup["key"]
        lab.start_sink()
        now = formatdate(localtime=False, usegmt=True)
        before = lab.run_phase("before", CASES, setup["passwords"], now)
        shipped = lab.read_sender_auth()
        print(json.dumps({"SenderAuth_shipped": shipped}, sort_keys=True))
        stored = lab.set_sign_domain(shipped)
        print(json.dumps({"SenderAuth_stored": stored}, sort_keys=True))
        after = lab.run_phase("after", (*CASES, BORROW), setup["passwords"], now)
        accepted_total = sum(1 for record in before + after if record["accepted"])
        raw_by_id = lab.collect(accepted_total)
        for record in before + after:
            signatures: list[Verification] = []
            raw = raw_by_id.get(record["message_id"]) if record["accepted"] else None
            if raw is not None:
                signatures = verify_signature(raw, key, SITES, SELECTOR)
            print(json.dumps({"phase": record["phase"], "label": record["label"], "mail_from": record["mail_from"],
                              "reply": record["reply"], "judgement": judge_case(record["accepted"], record["reply"], signatures)},
                             sort_keys=True))  # fmt: skip
        # Live refusal check: change one body byte of the signed A message from the after phase and verify again.
        a_after = next(r for r in after if r["label"] == CASES[1].label)
        signed = raw_by_id.get(a_after["message_id"], "")
        tampered = signed.replace("A plain test message.", "B plain test message.", 1)
        if not signed or tampered == signed:
            message = "the signed A message was not captured for the tamper check"
            raise RefusedError(message)
        outcome = verify_signature(tampered, key, SITES, SELECTOR)
        print(json.dumps({"tamper_check": "one body byte changed in the signed A message",
                          "judgement": judge_case(True, "", outcome)}, sort_keys=True))
        return 0
    finally:
        if log_out:
            logs = lab.docker(["logs", STALWART_NAME])
            Path(log_out).write_bytes(logs.stdout + logs.stderr)
        for note in lab.cleanup():
            print(note)


def helper_jmap() -> int:
    """Read {user, password, methodCalls} on stdin, post them to the admin API, print the response."""
    request = json.loads(sys.stdin.read())
    body = json.dumps({"using": ["urn:ietf:params:jmap:core"], "methodCalls": request["methodCalls"]}).encode()
    call = urllib.request.Request(f"http://{STALWART_IP}:8080/jmap", data=body, method="POST")
    token = base64.b64encode(f"{request['user']}:{request['password']}".encode()).decode("ascii")
    call.add_header("Authorization", f"Basic {token}")
    call.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(call, timeout=60) as reply:  # noqa: S310 - the lab's own server
        print(reply.read().decode("utf-8"))
    return 0


def helper_submit() -> int:
    """Read the jobs on stdin; send each as its account over implicit TLS; print one JSON result per job."""
    spec = json.loads(sys.stdin.read())
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for position, job in enumerate(spec["jobs"]):
        if position:
            # Stalwart's default inbound throttle allows 5 connections per second from one address.
            time.sleep(1.5)
        outcome: dict[str, Any] = {"label": job["label"], "mail_from": job["mail_from"], "ok": False, "reply": ""}
        try:
            with smtplib.SMTP_SSL(spec["host"], spec["port"], timeout=30, context=context, local_hostname="client.signspike.test") as client:
                client.login(job["user"], job["password"])
                client.sendmail(job["mail_from"], [RCPT], job["message"])
                outcome.update(ok=True, reply="250 accepted for delivery")
        except smtplib.SMTPResponseException as error:
            detail = error.smtp_error
            text = detail.decode("utf-8", "replace") if isinstance(detail, bytes) else str(detail)
            outcome["reply"] = f"{error.smtp_code} {text}"
        except (smtplib.SMTPException, OSError) as error:
            outcome["reply"] = f"{type(error).__name__}: {error}"
        print(json.dumps(outcome, sort_keys=True))
    return 0


def helper_sink(port: int) -> int:
    """Accept SMTP on `port` without authentication and log every message's raw bytes as one JSON line."""
    import socketserver  # local import: only the sink needs it

    class Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            self.wfile.write(b"220 sink ready\r\n")
            mail_from = ""
            while True:
                line = self.rfile.readline()
                if not line:
                    return
                verb = line.decode("latin-1").strip().upper()
                if verb.startswith(("EHLO", "HELO")):
                    self.wfile.write(b"250 sink\r\n")
                elif verb.startswith("MAIL FROM"):
                    mail_from = line.decode("latin-1").split("<", 1)[-1].split(">", 1)[0]
                    self.wfile.write(b"250 ok\r\n")
                elif verb.startswith("RCPT"):
                    self.wfile.write(b"250 ok\r\n")
                elif verb == "DATA":
                    self.wfile.write(b"354 end with .\r\n")
                    data = bytearray()
                    while True:
                        row = self.rfile.readline()
                        if not row or row == b".\r\n":
                            break
                        data += row[1:] if row.startswith(b"..") else row
                    text = bytes(data).decode("latin-1")
                    print(json.dumps({"mail_from": mail_from, "raw_b64": base64.b64encode(text.encode("latin-1")).decode("ascii")}), flush=True)
                    self.wfile.write(b"250 accepted\r\n")
                elif verb == "QUIT":
                    self.wfile.write(b"221 bye\r\n")
                    return
                else:
                    self.wfile.write(b"250 ok\r\n")

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    with Server(("0.0.0.0", port), Handler) as server:  # noqa: S104 - private lab network only
        print(f"listening on {port}", flush=True)
        server.serve_forever()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("mode", choices=["run", "jmap", "submit", "sink"], nargs="?", default="run")
    parser.add_argument("--port", type=int, default=SINK_PORT)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--log-out", default="", help="write Stalwart's log here before the lab is removed")
    args = parser.parse_args(argv)
    if args.mode == "jmap":
        return helper_jmap()
    if args.mode == "submit":
        return helper_submit()
    if args.mode == "sink":
        return helper_sink(args.port)
    return run_live(args.openssl, args.log_out)


if __name__ == "__main__":
    sys.exit(main())
