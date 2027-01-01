"""Unit tests for the app host's tenant entry point.

The host is a temporary directory and every downstream program is a fake that records its
arguments, so a refusal is proved by what did not run and what was not written. The cases a
controller key must never get through are each named for the guard they hold: break the guard
and the case beside it fails. Placeholders only; no value here is a real name, key or secret.
"""

import base64
import dataclasses
import errno
import fcntl
import hashlib
import inspect
import io
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Final, cast
from unittest import mock

import branchleft_tenant_entry as entry
from ruamel.yaml import YAML

ROLE = Path(__file__).resolve().parents[2]
ROLES = ROLE.parent
JUDGE = ROLE / "files" / "tenant_compose_check.py"
MAIL_KEY = ROLE / "files" / "branchleft_mail_key.py"
# A made-up site under the public sites domain, and a made-up key in the key's shape.
DOMAIN = "blog.sites.publicpress.co.uk"
SITE_URL = "https://" + DOMAIN
MAIL_KEY_VALUE = "EXAMPLE-key_0123456789abcdefghijklmnopqrstu"

SPOOL_CONTAINER = "mail-spool-for-all-tenant-sites-mail-spool-1"
SLUG = "example-tenant"
OTHER = "example-other"
CANARY = "EXAMPLE_SECRET_CANARY_7f3a"
OWNER_EMAIL = "owner@example.invalid"
TEMPLATE = "GHOST_DB_PASSWORD=\nGHOST_OWNER_EMAIL=\n"
VALUES = {
    "GHOST_DB_PASSWORD": CANARY,
    "GHOST_OWNER_EMAIL": OWNER_EMAIL,
    "GHOST_BULK_EMAIL_API_KEY": MAIL_KEY_VALUE,
}
CONTAINER_ID = "a" * 64
DEFERRED = "deferred: restart queued, the new file is read when the unit starts"
IMAGE_DIGEST = "sha256:" + "b" * 64
KEY_A = "ssh-ed25519 " + "A" * 68
KEY_B = "ssh-ed25519 " + "B" * 68
PIN = f"IMAGE=ghcr.io/branchleft/ghost-tenant@{IMAGE_DIGEST}\n"
BIND = "10.20.2.30"
# Every key of a Ghost service the host's template writes, with mail on. A parameter adds none.
FIXED_SERVICE_KEYS = {
    "image", "restart", "stop_grace_period", "user", "init", "read_only", "tmpfs", "cap_drop",
    "security_opt", "pids_limit", "mem_limit", "memswap_limit", "cpus", "cpu_shares", "ulimits",
    "logging", "ports", "environment", "networks", "volumes", "healthcheck",
}  # fmt: skip


def jget(document: object, *path: str) -> object:
    """Walk a parsed JSON document by keys.

    Raises:
        TypeError: at the first step that is not an object.
    """
    for key in path:
        if not isinstance(document, dict):
            raise TypeError(path)
        document = document[key]
    return document


def ghost_service_names(document: object) -> list[str]:
    """The names of the Ghost services a compose document carries (not a sidecar's)."""
    return sorted(name for name in jmap(document, "services") if name.startswith("ghost-"))


def jmap(document: object, *path: str) -> dict[str, object]:
    """Like jget, for a step that must be an object.

    Raises:
        TypeError: when it is not.
    """
    value = jget(document, *path)
    if not isinstance(value, dict):
        raise TypeError(path)
    return value


def environment_of(parameters: Mapping[str, object]) -> dict[str, object]:
    """The environment of a parameter set, as a plain dict."""
    return dict(cast(Mapping[str, object], parameters["environment"]))


def stack_parameters(**changes: object) -> dict[str, object]:
    """The parameters of a plain `stack` request: a size, mail on, and a small environment."""
    parameters: dict[str, object] = {
        "size": "standard",
        "mail": True,
        "environment": {
            "url": SITE_URL,
            "mail__options__auth__user": DOMAIN,
            "bulkEmail__mailgun__domain": DOMAIN,
            "database__client": "mysql",
            "database__connection__password": {"secret": "GHOST_DB_PASSWORD"},
            "mail__options__port": 587,
            "privacy__useGravatar": False,
        },
    }
    parameters.update(changes)
    return parameters


CONTRACT_PATH = Path(__file__).parent / "contract" / "tenant-entry.json"


def contract() -> dict[str, object]:
    """The platform renderer's contract file, vendored byte for byte beside these tests.

    Raises:
        TypeError: when the file is not the shape the contract states.
    """
    loaded: object = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise TypeError(CONTRACT_PATH)
    return {str(key): value for key, value in loaded.items()}


def contract_caps() -> dict[str, dict[str, object]]:
    """The platform's three size tiers, each a mapping of its four caps.

    Raises:
        TypeError: when the file is not the shape the contract states.
    """
    caps = contract()["resourceCaps"]
    if not isinstance(caps, dict):
        raise TypeError(caps)
    tiers: dict[str, dict[str, object]] = {}
    for tier, values in caps.items():
        if not isinstance(values, dict):
            raise TypeError(values)
        tiers[str(tier)] = {str(key): value for key, value in values.items()}
    return tiers


def contract_names() -> list[str]:
    """The environment names the platform's renderer produces, sorted as the file holds them.

    Raises:
        TypeError: when the file is not the shape the contract states.
    """
    names = contract()["environmentNames"]
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise TypeError(names)
    return [str(name) for name in names]


def contract_strings(key: str) -> list[str]:
    """A list of strings the contract file states under `key`.

    Raises:
        TypeError: when the file is not the shape the contract states.
    """
    values = contract()[key]
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise TypeError(values)
    return [str(value) for value in values]


def contract_exit_codes() -> dict[str, int]:
    """The exit codes the contract names, by word.

    Raises:
        TypeError: when the file is not the shape the contract states.
    """
    codes = contract()["entryExitCodes"]
    if not isinstance(codes, dict) or not all(isinstance(code, int) for code in codes.values()):
        raise TypeError(codes)
    return {str(word): int(code) for word, code in codes.items()}


def make_key(number: int) -> str:
    """A well-formed ed25519 public key, `number` apart from the others."""
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([number]) * 32
    return f"ssh-ed25519 {base64.b64encode(blob).decode('ascii')}"


KEY = make_key(1)


def tenant_compose_text(slug: str = SLUG, uid: int = 30000, **service: object) -> str:
    """A placeholder stack with the shape the renderer produces, which the judge accepts.

    JSON is YAML, so the text is the JSON of the document. Keyword arguments are set on the
    service, or removed from it when the value is None, to make the stack break one rule.
    """
    app: dict[str, object] = {
        "image": "${IMAGE}",
        "user": f"{uid}:{uid}",
        "ports": ["10.20.2.30:40000:2368"],
        "environment": {
            "db": "${GHOST_DB_PASSWORD:?set GHOST_DB_PASSWORD in the env file}",
            "owner": "${GHOST_OWNER_EMAIL:?set GHOST_OWNER_EMAIL in the env file}",
        },
        "volumes": [f"ghost-{slug}-content:/var/lib/ghost/content"],
    }
    for key, value in service.items():
        if value is None:
            del app[key]
        else:
            app[key] = value
    document: dict[str, object] = {
        "name": slug,
        "services": {"app": app},
        "volumes": {f"ghost-{slug}-content": {"external": True}},
    }
    return json.dumps(document)


@dataclasses.dataclass
class Call:
    """One program run the fakes saw."""

    argv: list[str]
    stdin: bytes | None
    template_text: str | None = None
    timeout: float = 0.0


class FakeHost:
    """A temporary app host: its directories, its downstream programs and a record of both."""

    def __init__(self, case: unittest.TestCase, root: Path) -> None:
        self.case = case
        self.root = root
        self.etc = root / "etc"
        self.opt = root / "opt"
        self.entry = self.etc / "tenant-entry"
        self.paths = entry.Paths(
            env="/fake/env",
            etc_dir=str(self.etc),
            opt_dir=str(self.opt),
            entry_dir=str(self.entry),
            volume_program="/fake/volume",
            secrets_program="/fake/secrets",
            owner_program="/fake/owner.mjs",
            slot_program="/fake/slot",
            judge_module=str(JUDGE),
            mail_key_module=str(MAIL_KEY),
            systemctl="/fake/systemctl",
            docker="/fake/docker",
            router_env_dir=str(self.etc / "tenant-health"),
            router_unit_file=str(self.etc / "systemd" / "branchleft-tenant-health@.service"),
            node="/fake/node",
            import_dir=str(root / "import"),
            awaiting_dir=str(root / "awaiting"),
            age="/fake/age",
            age_keygen="/fake/age-keygen",
            root_uid=os.geteuid(),
        )
        self.entry.mkdir(parents=True)
        os.chmod(self.entry, 0o700)
        # The router is on: the release has installed its unit template and env directory.
        (self.etc / "systemd").mkdir()
        (self.etc / "systemd" / "branchleft-tenant-health@.service").write_text("[Unit]\n")
        (self.etc / "tenant-health").mkdir()
        self.import_dir = root / "import"
        self.import_dir.mkdir()
        os.chmod(self.import_dir, 0o700)
        self.awaiting_dir = root / "awaiting"
        self.awaiting_dir.mkdir()
        os.chmod(self.awaiting_dir, 0o700)
        self.opt.mkdir()
        (self.etc / "deploy-slots").mkdir()
        address = self.entry / entry.BIND_ADDRESS_FILE
        address.write_text(BIND + "\n", encoding="ascii")
        os.chmod(address, 0o600)
        self.calls: list[Call] = []
        self.claims: dict[str, int] = {}
        self.enabled: set[str] = set()
        self.running: set[str] = set()
        # `try-restart` queued on a running unit; `restart` is a plain start-or-restart, which the
        # program must never use for a stopped unit. Both are recorded, so a test tells them apart.
        self.restarted: list[str] = []
        self.started: list[str] = []
        self.router_started: list[str] = []
        self.restart_returncode = 0
        # The claim's router start: a nonzero value fails `systemctl start` of the router unit.
        self.router_start_rc = 0
        # A unit state the fake reports from `is-active` whatever else is true (e.g. "activating").
        self.states: dict[str, str] = {}
        self.volume_returncode = 0
        self.secrets_stderr = ""
        self.secrets_returncode = 0
        self.slot_returncode = 0
        self.containers = CONTAINER_ID
        # The mail spool's answers to the probe and to `register`, and what it was asked.
        self.spool_probe = entry.Outcome(2, "", "Refused: standard input must hold one key")
        self.spool_register = entry.Outcome(0, "Registered ok\n", "")
        self.spool_calls: list[tuple[list[str], bytes | None]] = []
        # The health the fake reports for each running container, and the service it is named for.
        self.health = "healthy"
        self.service = "ghost-a"
        self.owner_returncode = 0
        # Image references the host's local store holds, and whether a pull succeeds.
        self.images: set[str] = set()
        self.pull_returncode = 0
        self.pull_stopped = False
        self.log: list[str] = []
        # The promotion import's downstream programs: age, age-keygen and the container's runner.
        self.age_version_rc = 0
        self.keygen_rc = 0
        self.keygen_output: str | None = None
        self.keys_made = 0
        self.runner_present_rc = 0
        self.import_rc = 0
        self.import_stdout = REPORT
        self.import_stderr = ""
        self.import_argv: list[list[str]] = []
        self.import_stdin: bytes | None = None
        # The start marker inside the container: None when absent. The fake program writes a pass
        # into it when it passes, as ghost-platform's runner is to do.
        self.marker_text: str | None = None
        self.import_raises: BaseException | None = None
        self.stop_rc = 0
        self.stops: list[list[str]] = []
        self.reset_argv: list[list[str]] = []
        self.reset_rc = 0
        self.site_out = "private\n"
        self.site_rc = 0
        self.state_out = (
            json.dumps(
                {"counts": {"posts": 2, "pages": 2, "members": 2}, "newest": None, "hashes": {}}
            )
            + "\n"
        )
        self.state_rc = 0
        # The import directory as the program was started: what was on disk during the run.
        self.seen_in_import: dict[str, bytes] = {}
        # Set by the container test: the real docker binary, run as it is.
        self.real_docker: str | None = None
        # The exit code of `docker network inspect`: 0 when the site's mail network is on the host.
        self.network_rc = 0

    def runner(
        self, argv: Sequence[str], stdin: bytes | None, timeout: float = entry.STEP_TIMEOUT_SECONDS
    ) -> entry.Outcome:
        """Answer as each downstream program would, and record the call and its limit."""
        call = Call(list(argv), stdin, timeout=timeout)
        self.calls.append(call)
        program, args = argv[0], list(argv[1:])
        if self.real_docker is not None and program == self.real_docker:
            return entry.run_command(argv, stdin, timeout=timeout or entry.STEP_TIMEOUT_SECONDS)
        if program == self.paths.ssh_keygen:
            # The signing step runs the real ssh-keygen: its signature is checked by the demo host.
            return entry.run_command(argv, stdin, timeout=timeout or entry.STEP_TIMEOUT_SECONDS)
        if program == "/fake/volume":
            return self.volume(args)
        if program == "/fake/secrets":
            return self.secrets(args, call, stdin)
        if program == "/fake/systemctl":
            return self.systemctl(args)
        if program == "/fake/slot":
            return self.slot(args, stdin)
        if program == "/fake/env":
            # `env DOCKER_CONFIG=DIR docker ...`: the config must be the registry key's directory.
            self.case.assertEqual(args[0], "DOCKER_CONFIG=/etc/branchleft/registry/docker")
            self.case.assertEqual(args[1], "/fake/docker")
            return self.docker(args[2:])
        if program == "/fake/docker" and args[:1] == ["exec"]:
            return self.docker_exec(args, stdin)
        if program == "/fake/docker":
            return self.docker(args)
        if program == "/fake/age":
            return self.age(args, stdin)
        if program == "/fake/age-keygen":
            return self.keygen(args)
        if program == "/fake/node":
            return entry.Outcome(self.owner_returncode, '{"created":true}\n', "")
        self.case.fail(f"an unexpected program ran: {program}")

    def docker(self, args: list[str]) -> entry.Outcome:
        if args[:2] == ["network", "inspect"]:
            # Answers with the network's name, as `--format={{.Name}}` does, when it is there.
            return entry.Outcome(
                self.network_rc, args[-1] + "\n" if self.network_rc == 0 else "", ""
            )
        if args[:2] == ["image", "inspect"]:
            return entry.Outcome(0 if args[-1] in self.images else 1, "", "")
        if args[:1] == ["inspect"]:
            # One line per container id given after the format: service, health, image.
            rows = f"{self.service}|{self.health}|{IMAGE_REF}\n"
            return entry.Outcome(0, rows * len(args[3:]), "")
        if args[0] == "pull":
            self.case.assertEqual(args[1:-1], ["--quiet"])
            if self.pull_stopped:
                # What the runner does when its limit ends the pull: the step fails, nothing kept.
                raise entry.FailedError("timeout")
            if self.pull_returncode == 0:
                self.images.add(args[-1])
            return entry.Outcome(self.pull_returncode, "", "EXAMPLE pull refusal")
        return entry.Outcome(0, self.containers + "\n" if self.containers else "", "")

    def age(self, args: list[str], stdin: bytes | None) -> entry.Outcome:
        """A stand-in for age.

        A key's public half is named in its file, and a bundle is 'AGE:<public>:' + plaintext.
        """
        if args == ["--version"]:
            return entry.Outcome(self.age_version_rc, "v1.2.3\n", "")
        self.case.assertEqual(args[:2], ["-d", "-i"])
        identity = Path(args[2])
        if not identity.exists():
            return entry.Outcome(1, "", "EXAMPLE no identity")
        public = identity.read_text(encoding="ascii").split()[-1].encode()
        if stdin is None or not stdin.startswith(b"AGE:" + public + b":"):
            return entry.Outcome(1, "", "EXAMPLE no matching identity")
        return entry.Outcome(0, "", "", stdin[len(b"AGE:" + public + b":") :])

    def keygen(self, args: list[str]) -> entry.Outcome:
        self.case.assertEqual(args[0], "-o")
        if self.keygen_rc:
            return entry.Outcome(self.keygen_rc, "", "EXAMPLE keygen refusal")
        public = "age1" + CHARSET[self.keys_made % len(CHARSET)] * 58
        self.keys_made += 1
        Path(args[1]).write_text(f"# created\nAGE-SECRET-KEY-FAKE {public}\n", encoding="ascii")
        os.chmod(args[1], 0o600)
        text = self.keygen_output if self.keygen_output is not None else f"Public key: {public}\n"
        return entry.Outcome(0, "", text)

    def docker_exec(self, args: list[str], stdin: bytes | None) -> entry.Outcome:
        if "sh" in args:
            self.stops.append(["/fake/docker", *args])
            return entry.Outcome(self.stop_rc, "", "")
        # The marker is read by `cat`, and tested by `test -f`. The import's own argv names the
        # marker too (as --marker), so only the last words of the command tell the three apart.
        if SPOOL_CONTAINER in args:
            self.spool_calls.append((list(args), stdin))
            return self.spool_probe if "--sender-domain" not in args else self.spool_register
        if args[-2:] == ["cat", entry.IMPORT_MARKER]:
            return entry.Outcome(0, self.marker_text or "", "")
        if args[-3:] == ["test", "-f", entry.IMPORT_MARKER]:
            return entry.Outcome(0 if self.marker_text is not None else 1, "", "")
        if args[-3:] == ["test", "-f", entry.IMPORT_RUNNER]:
            return entry.Outcome(self.runner_present_rc, "", "")
        if "--site-state" in args:
            return entry.Outcome(self.state_rc, self.state_out, "")
        if "--site-private" in args:
            return entry.Outcome(self.site_rc, self.site_out, "")
        if "--reset" in args:
            self.reset_argv.append(["/fake/docker", *args])
            if self.reset_rc == 0:
                self.marker_text = None
            return entry.Outcome(self.reset_rc, "", "")
        self.import_argv.append(["/fake/docker", *args])
        self.import_stdin = stdin
        self.seen_in_import = {
            p.name: p.read_bytes() for p in self.import_dir.iterdir() if p.is_file()
        }
        if self.import_raises is not None:
            raise self.import_raises
        if self.import_rc == 0:
            self.marker_text = marker_from_run(args)
        return entry.Outcome(self.import_rc, self.import_stdout, self.import_stderr)

    def volume(self, args: list[str]) -> entry.Outcome:
        if args == ["--list-claims"]:
            return entry.Outcome(0, "".join(f"{s}={u}\n" for s, u in self.claims.items()), "")
        self.case.assertEqual(args[0], "--uid")
        if self.volume_returncode == 0:
            self.claims[args[2]] = int(args[1])
        return entry.Outcome(self.volume_returncode, "", "EXAMPLE volume refusal")

    def secrets(self, args: list[str], call: Call, stdin: bytes | None) -> entry.Outcome:
        template_file = args[1].removeprefix("--template-file=")
        call.template_text = Path(template_file).read_text(encoding="utf-8")
        if self.secrets_returncode != 0:
            return entry.Outcome(self.secrets_returncode, "", self.secrets_stderr)
        slug = args[0].removeprefix("--slug=")
        target = self.etc / f"{slug}.env"
        values: dict[str, str] = json.loads(stdin or b"{}")
        target.write_text(
            "".join(f"{name}={value}\n" for name, value in values.items()), encoding="utf-8"
        )
        os.chmod(target, 0o600)
        return entry.Outcome(0, "written\nkey GHOST_DB_PASSWORD\n", "")

    def systemctl(self, args: list[str]) -> entry.Outcome:
        unit = args[-1]
        if args[0] == "enable":
            self.enabled.add(unit)
            return entry.Outcome(0, "", "")
        if args[0] == "try-restart":
            self.case.assertEqual(args[1:-1], ["--no-block"])
            if unit in self.running:
                self.restarted.append(unit)
            if self.restart_returncode:
                return entry.Outcome(self.restart_returncode, "", "EXAMPLE restart refusal")
            return entry.Outcome(0, "", "")
        if args[0] == "start":
            # The claim's router is the only unit `start` names; the tenant's own unit never is.
            self.router_started.append(unit)
            if self.router_start_rc:
                return entry.Outcome(self.router_start_rc, "", "EXAMPLE start refusal")
            self.running.add(unit)
            return entry.Outcome(0, "", "")
        if args[0] == "restart":
            self.started.append(unit)
            self.running.add(unit)
            return entry.Outcome(0, "", "")
        if args[0] == "is-active":
            if unit in self.states:
                state = self.states[unit]
                return entry.Outcome(0 if state == "active" else 3, state + "\n", "")
            if unit in self.running:
                return entry.Outcome(0, "active\n", "")
            return entry.Outcome(3, "inactive\n", "")
        self.case.assertEqual(args[0], "is-enabled")
        if unit in self.enabled:
            return entry.Outcome(0, "enabled\n", "")
        return entry.Outcome(1, "disabled\n", "")

    def slot(self, args: list[str], stdin: bytes | None) -> entry.Outcome:
        self.case.assertIsNotNone(stdin)
        if self.slot_returncode != 0:
            return entry.Outcome(self.slot_returncode, "", "EXAMPLE slot refusal " + KEY)
        slug = args[-1]
        (self.etc / "deploy-slots" / f"{slug}.pub").write_text("x", encoding="utf-8")
        return entry.Outcome(0, "granted\n", "")

    def request(
        self, command: str | None, payload: object = None, raw: bytes | None = None
    ) -> tuple[int, str, str]:
        """Run one request the way sshd and sudo hand it over, and return code, stdout, stderr."""
        data = (
            raw if raw is not None else (b"" if payload is None else json.dumps(payload).encode())
        )
        environ = {} if command is None else {"SSH_ORIGINAL_COMMAND": command}
        out, err = io.StringIO(), io.StringIO()
        code = entry.main(
            [entry.SERVE_FLAG],
            environ,
            io.BytesIO(data),
            out,
            err,
            paths=self.paths,
            runner=self.runner,
            log=self.log.append,
            geteuid=os.geteuid,
        )
        return code, out.getvalue(), err.getvalue()

    def files(self) -> list[str]:
        """Every path under the host, so a case can show nothing was written."""
        return sorted(
            str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.name != ".lock"
        )

    def claim(self, slug: str = SLUG) -> None:
        code, _out, err = self.request(f"claim {slug}")
        self.case.assertEqual(code, 0, err)

    def get_to(self, stage: str, slug: str = SLUG) -> None:
        """Take a slug through the steps, in order, up to and including `stage`."""
        order = ["claim", "secrets", "enable", "key"]
        for step in order[: order.index(stage) + 1]:
            if step == "claim":
                if not (self.entry / f"{slug}.json").exists():
                    self.claim(slug)
            elif step == "secrets":
                code, _o, err = self.request(
                    f"secrets {slug}", {"template": TEMPLATE, "values": VALUES}
                )
                self.case.assertEqual(code, 0, err)
            elif step == "enable":
                self.case.assertEqual(self.request(f"enable {slug}")[0], 0)
            else:
                self.case.assertEqual(self.request(f"key {slug}", {"public_key": KEY})[0], 0)

    def stack(self, slug: str = SLUG, /, **parameters: object) -> tuple[int, str, str]:
        """Ask for a slug's compose file as the controller does: parameters, and nothing else.

        With no keyword arguments the request is a plain one; with some, it carries exactly those.
        """
        body = parameters if parameters else stack_parameters()
        return self.request(f"stack {slug}", body)

    def hand_made_tenant(self, slug: str = OTHER) -> None:
        """A tenant set up by hand: a claim, a secrets file, a stack directory and a slot."""
        self.claims[slug] = 30500
        (self.etc / f"{slug}.env").write_text("HAND=1\n", encoding="utf-8")
        os.chmod(self.etc / f"{slug}.env", 0o600)
        (self.opt / slug).mkdir()
        (self.etc / "deploy-slots" / f"{slug}.pub").write_text("x", encoding="utf-8")


CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
PROMOTION = "promo-1"
DEMO = "https://demo.example.invalid"
BUNDLE = b"TAR-PLAINTEXT-EXAMPLE-7f3a"
ATTEMPT = "attempt-1"
MEDIA_BASE = "https://media.example.invalid/bucket/tenant"
# The rendered environment as the renderer writes a gateway tenant's media feature: the address and
# the prefix sit under wrappedConfig, and staticFileURLPrefix is a key prefix, not an address.
RENDERED = {
    "url": SITE_URL,
    "mail__options__auth__user": DOMAIN,
    "bulkEmail__mailgun__domain": DOMAIN,
    "storage__media__wrappedConfig__cdnUrl": "https://media.example.invalid/bucket",
    "storage__media__wrappedConfig__tenantPrefix": "tenant",
    "storage__media__wrappedConfig__staticFileURLPrefix": "content/media",
}
PASS_MARKER = json.dumps(
    {
        "state": "passed",
        "promotion": PROMOTION,
        "counts": {"posts": 2, "pages": 2, "members": 2},
        "uploads": {"images/a.png": "https://m/a"},
    }
)
REPORT = json.dumps(
    {"counts": {"posts": 2, "pages": 2, "members": 2}, "uploads": {"images/a.png": "https://m/a"}}
)


def prepare_import(case: "EntryTestCase") -> None:
    """A claimed, awaiting, rendered and enabled slug, with its key made: ready to import into."""
    case.host.get_to("secrets")
    code, _o, err = case.host.request(f"await-import {SLUG}", {"promotion": PROMOTION})
    case.assertEqual(code, 0, err)
    code, _o, err = case.host.stack(**stack_parameters(environment=RENDERED))
    case.assertEqual(code, 0, err)
    case.assertEqual(case.host.request(f"enable {SLUG}")[0], 0)
    code, out, err = case.host.request(
        f"import-key {SLUG}", {"promotion": PROMOTION, "attempt": ATTEMPT}
    )
    case.assertEqual(code, 0, err)
    case.public = out.strip()


def key_file(host: "FakeHost", promotion: str = PROMOTION, attempt: str = ATTEMPT) -> Path:
    """Where the host keeps one slug's private key for one promotion and attempt."""
    return host.import_dir / f"{SLUG}.{promotion}.{attempt}.key"


def sidecar_file(host: "FakeHost", promotion: str = PROMOTION, attempt: str = ATTEMPT) -> Path:
    return host.import_dir / f"{SLUG}.{promotion}.{attempt}.json"


class EntryTestCase(unittest.TestCase):
    # The import's public key, once a test has made one.
    public: str = ""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.host = FakeHost(self, Path(self._tmp.name))

    def assert_refused(
        self, result: tuple[int, str, str], reason: str, *, code: int = entry.EXIT_REFUSED
    ) -> None:
        self.assertEqual(result[0], code, result)
        self.assertEqual(result[1], "")
        self.assertEqual(result[2], f"refused: {reason}\n")


class RequestShapeTests(EntryTestCase):
    """The request text is two checked words. Nothing else reaches a program or a path."""

    def test_hostile_request_text_is_refused_before_anything_runs(self) -> None:
        hostile = [
            None,
            "",
            "claim",
            "claim ",
            "claim example-tenant extra",
            "claim example-tenant;id",
            "claim example-tenant && id",
            "claim $(id)",
            "claim `id`",
            "claim example-tenant\n",
            "claim example-tenant\nclaim example-other",
            "claim ../example-other",
            "claim /etc/passwd",
            "claim Example",
            "claim example_tenant",
            "claim " + "a" * 27,
            "claim -example",
            "claim example-",
            "claim 1example",
            "claim example\x00",
            "claim exämple",
            "bash",
            "sh -c id",
            "scp -t /tmp",
            "x" * 200,
        ]
        before = self.host.files()
        for text in hostile:
            with self.subTest(text=text):
                code, out, err = self.host.request(text)
                self.assertEqual((code, out), (entry.EXIT_REFUSED, ""))
                self.assertRegex(err, r"\Arefused: (request-shape|slug-shape)\n\Z")
                self.assertNotIn("example", err)
        self.assertEqual(self.host.calls, [])
        self.assertEqual(self.host.files(), before)

    def test_unknown_verbs_are_refused_by_word(self) -> None:
        for verb in ("revoke", "delete", "shell", "rotate", "list"):
            with self.subTest(verb=verb):
                self.assert_refused(self.host.request(f"{verb} {SLUG}"), "unknown-verb")
        self.assertEqual(self.host.calls, [])

    def test_a_slug_at_the_length_limit_is_accepted_and_one_past_it_is_not(self) -> None:
        self.assertEqual(self.host.request("status " + "a" * 26)[0], entry.EXIT_DONE)
        self.assertEqual(self.host.request("status " + "a" * 27)[0], entry.EXIT_REFUSED)

    def test_only_the_serve_flag_is_accepted_and_only_as_root(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        for argv in ([], ["--other"], [entry.SERVE_FLAG, "extra"], ["claim", SLUG]):
            with self.subTest(argv=argv):
                code = entry.main(argv, {}, io.BytesIO(), out, err, paths=self.host.paths)
                self.assertEqual(code, entry.EXIT_USAGE)
        code = entry.main(
            [entry.SERVE_FLAG],
            {"SSH_ORIGINAL_COMMAND": f"claim {SLUG}"},
            io.BytesIO(),
            out,
            err,
            paths=dataclasses.replace(self.host.paths, root_uid=os.geteuid() + 1),
            geteuid=os.geteuid,
        )
        self.assertEqual(code, entry.EXIT_REFUSED)
        self.assertEqual(self.host.calls, [])


class ClaimTests(EntryTestCase):
    def test_claim_takes_the_first_free_uid_and_ports_and_makes_the_volumes(self) -> None:
        code, out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(
            out, "claimed uid=30000 port_a=40000 port_b=40001 port_health=40002 port_front=40003\n"
        )
        self.assertEqual(self.host.claims, {SLUG: 30000})
        self.assertEqual(
            self.host.calls[-1].argv, ["/fake/volume", "--uid", "30000", SLUG], self.host.calls
        )
        marker = self.host.entry / f"{SLUG}.json"
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)

    def test_a_second_claim_skips_every_taken_uid_and_port(self) -> None:
        self.host.claims["example-hand"] = 30000
        self.host.claim()
        self.host.claims["example-hand2"] = 30002
        code, out, _err = self.host.request(f"claim {OTHER}")
        self.assertEqual(code, entry.EXIT_DONE)
        self.assertEqual(
            out, "claimed uid=30003 port_a=40004 port_b=40005 port_health=40006 port_front=40007\n"
        )

    def test_a_claim_never_takes_the_demo_router_uid_30008(self) -> None:
        # Guard: demo-router's fixed uid 30008 lies inside the tenant range. With eight tenants
        # claimed (30000-30007), the ninth must skip 30008, which demo-router already runs as.
        for index in range(8):
            self.host.claims[f"example-hand{index}"] = 30000 + index
        code, out, _err = self.host.request(f"claim {OTHER}")
        self.assertEqual(code, entry.EXIT_DONE)
        self.assertTrue(out.startswith("claimed uid=30009 "), out)

    def test_a_slug_that_exists_anywhere_is_refused_and_nothing_is_written(self) -> None:
        # Guard: slug_in_use and the claim check. A tenant set up by hand is never touched.
        for existing in ("claim", "env", "stack", "slot", "marker"):
            with self.subTest(existing=existing):
                self.setUp()
                if existing == "claim":
                    self.host.claims[SLUG] = 30001
                elif existing == "env":
                    (self.host.etc / f"{SLUG}.env").write_text("HAND=1\n", encoding="utf-8")
                elif existing == "stack":
                    (self.host.opt / SLUG).mkdir()
                elif existing == "slot":
                    (self.host.etc / "deploy-slots" / f"{SLUG}.pub").write_text("x")
                else:
                    (self.host.entry / f"{SLUG}.json").write_text("{}")
                before = self.host.files()
                self.assert_refused(self.host.request(f"claim {SLUG}"), "slug-in-use")
                self.assertEqual(self.host.files(), before)
                self.assertEqual([c.argv[1:2] for c in self.host.calls if "--uid" in c.argv], [])

    def test_a_second_claim_of_the_same_slug_is_refused(self) -> None:
        self.host.claim()
        self.assert_refused(self.host.request(f"claim {SLUG}"), "slug-in-use")

    def test_a_failed_volume_step_frees_the_slug_when_no_claim_was_made(self) -> None:
        self.host.volume_returncode = 1
        code, _out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("failed: volumes\n", err)
        self.assertFalse((self.host.entry / f"{SLUG}.json").exists())

    def test_a_failed_volume_step_keeps_the_marker_when_a_claim_exists(self) -> None:
        original = self.host.volume

        def claim_then_fail(args: list[str]) -> entry.Outcome:
            if args[0] == "--uid":
                self.host.claims[args[2]] = int(args[1])
                return entry.Outcome(1, "", "EXAMPLE partial")
            return original(args)

        self.host.volume = claim_then_fail  # type: ignore[method-assign]
        self.assertEqual(self.host.request(f"claim {SLUG}")[0], entry.EXIT_FAILED)
        self.assertTrue((self.host.entry / f"{SLUG}.json").exists())

    def test_a_timed_out_volume_step_frees_the_slug_and_a_retry_succeeds(self) -> None:
        original = self.host.volume

        def timeout_on_claim(args: list[str]) -> entry.Outcome:
            if args[0] == "--uid":
                raise entry.FailedError("timeout")
            return original(args)

        self.host.volume = timeout_on_claim  # type: ignore[method-assign]
        code, _out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("failed: timeout\n", err)
        self.assertFalse((self.host.entry / f"{SLUG}.json").exists())
        self.host.volume = original  # type: ignore[method-assign]
        self.host.claim()
        self.assertEqual(self.host.claims, {SLUG: 30000})

    def test_a_missing_volume_program_frees_the_slug_and_a_retry_succeeds(self) -> None:
        original = self.host.volume

        # The listing at the start of the claim works; the program is gone when the claim runs.
        def missing_on_claim(args: list[str]) -> entry.Outcome:
            if args[0] == "--uid":
                raise entry.FailedError("program-missing")
            return original(args)

        self.host.volume = missing_on_claim  # type: ignore[method-assign]
        code, _out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("failed: program-missing\n", err)
        self.assertFalse((self.host.entry / f"{SLUG}.json").exists())
        self.host.volume = original  # type: ignore[method-assign]
        self.host.claim()
        self.assertEqual(self.host.claims, {SLUG: 30000})

    def test_a_timeout_with_an_unreadable_listing_keeps_the_marker_and_a_retry_claims_cleanly(
        self,
    ) -> None:
        # Guard: release_unclaimed_marker keeps the marker when the listing fails, because the
        # claim may stand. The retry settles the marker with a working listing and claims again.
        original = self.host.volume
        listings: list[str] = []

        def timeout_then_no_listing(args: list[str]) -> entry.Outcome:
            if args == ["--list-claims"]:
                listings.append("listed")
                if len(listings) > 1:
                    raise entry.FailedError("timeout")
                return original(args)
            raise entry.FailedError("timeout")

        self.host.volume = timeout_then_no_listing  # type: ignore[method-assign]
        code, _out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("failed: timeout\n", err)
        self.assertTrue((self.host.entry / f"{SLUG}.json").exists())
        self.host.volume = original  # type: ignore[method-assign]
        self.host.claim()
        self.assertEqual(self.host.claims, {SLUG: 30000})

    def test_a_timeout_after_the_claim_with_a_failed_listing_keeps_the_claim_and_the_steps_go_on(
        self,
    ) -> None:
        # Guard: a claim that stands keeps its marker, so a retry is refused as in use and does
        # not take a second uid, and the later steps still reach the claimed slug.
        original = self.host.volume
        listings: list[str] = []

        def claim_then_timeout(args: list[str]) -> entry.Outcome:
            if args == ["--list-claims"]:
                listings.append("listed")
                if len(listings) > 1:
                    raise entry.FailedError("timeout")
                return original(args)
            self.host.claims[args[2]] = int(args[1])
            raise entry.FailedError("timeout")

        self.host.volume = claim_then_timeout  # type: ignore[method-assign]
        code, _out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("failed: timeout\n", err)
        self.assertEqual(self.host.claims, {SLUG: 30000})
        self.host.volume = original  # type: ignore[method-assign]
        self.assert_refused(self.host.request(f"claim {SLUG}"), "slug-in-use")
        self.assertIn("volumes=yes", self.host.request(f"status {SLUG}")[1])
        self.assertEqual(
            self.host.request(f"secrets {SLUG}", {"template": TEMPLATE, "values": VALUES})[0],
            entry.EXIT_DONE,
        )

    def test_a_marker_that_cannot_be_written_leaves_no_marker_and_a_retry_claims(self) -> None:
        # Guard: write_marker writes a temporary file, syncs it and links it. A full disk must not
        # leave a half marker, which would refuse every later claim for every slug.
        with mock.patch("os.fsync", side_effect=OSError(errno.ENOSPC, "full")):
            code, out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual((code, out), (entry.EXIT_FAILED, ""))
        self.assertIn("failed: marker\n", err)
        self.assertEqual([c.argv for c in self.host.calls if "--uid" in c.argv], [])
        self.assertEqual(
            sorted(self.host.entry.iterdir()),
            [self.host.entry / ".lock", self.host.entry / entry.BIND_ADDRESS_FILE],
        )
        self.host.claim()
        self.assertEqual(self.host.claims, {SLUG: 30000})

    def test_a_termination_during_the_volume_step_frees_the_slug_and_a_retry_succeeds(self) -> None:
        # Guard: on_termination raises Terminated inside the claim, so the claim's cleanup runs.
        # The handler is restored afterwards.
        original = self.host.volume
        for number in entry.TERMINATION_SIGNALS:
            with self.subTest(signal=number.name):

                def terminated_on_claim(args: list[str], sent: int = number) -> entry.Outcome:
                    if args[0] == "--uid":
                        os.kill(os.getpid(), sent)
                    return original(args)

                self.host.volume = terminated_on_claim  # type: ignore[method-assign]
                code, out, err = self.host.request(f"claim {SLUG}")
                self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: terminated\n"))
                self.assertEqual(
                    sorted(self.host.entry.iterdir()),
                    [self.host.entry / ".lock", self.host.entry / entry.BIND_ADDRESS_FILE],
                )
                self.assertIsNot(signal.getsignal(number), entry.on_termination)
        self.host.volume = original  # type: ignore[method-assign]
        self.host.claim()
        self.assertEqual(self.host.claims, {SLUG: 30000})

    def test_a_termination_after_the_claim_keeps_the_claim_and_a_retry_is_refused_in_use(
        self,
    ) -> None:
        # Guard: the listing after a termination still sees a claim that stands; its marker stays.
        original = self.host.volume

        def claim_then_terminated(args: list[str]) -> entry.Outcome:
            if args[0] == "--uid":
                self.host.claims[args[2]] = int(args[1])
                os.kill(os.getpid(), signal.SIGTERM)
            return original(args)

        self.host.volume = claim_then_terminated  # type: ignore[method-assign]
        code, _out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual((code, err), (entry.EXIT_FAILED, "failed: terminated\n"))
        self.host.volume = original  # type: ignore[method-assign]
        self.assert_refused(self.host.request(f"claim {SLUG}"), "slug-in-use")
        self.assertIn("volumes=yes", self.host.request(f"status {SLUG}")[1])

    def test_an_unreadable_claim_list_stops_the_request(self) -> None:
        original = self.host.volume

        def broken(args: list[str]) -> entry.Outcome:
            if args == ["--list-claims"]:
                return entry.Outcome(0, "not a claim line\n", "")
            return original(args)

        self.host.volume = broken  # type: ignore[method-assign]
        code, _out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("claims-unreadable", err)
        self.assertEqual(
            sorted(p.name for p in self.host.entry.iterdir()), [".lock", entry.BIND_ADDRESS_FILE]
        )

    def test_the_uid_range_can_run_out(self) -> None:
        self.host.claims = {f"example-{n}": n for n in range(entry.UID_MIN, entry.UID_MAX + 1)}
        self.assert_refused(self.host.request(f"claim {SLUG}"), "no-free-uid")


class OrderTests(EntryTestCase):
    """The secrets file comes before the service, and nothing runs for a slug never claimed."""

    def test_enable_before_the_secrets_file_is_refused_and_systemctl_never_runs(self) -> None:
        # Guard: require_secrets. This is the service-before-secrets case.
        self.host.claim()
        calls_before = len(self.host.calls)
        self.assert_refused(self.host.request(f"enable {SLUG}"), "secrets-first")
        self.assertEqual(self.host.enabled, set())
        self.assertNotIn("enable", [c.argv[1] for c in self.host.calls[calls_before:]])

    def test_key_and_owner_before_the_service_is_enabled_are_refused(self) -> None:
        self.host.get_to("secrets")
        self.assert_refused(self.host.request(f"key {SLUG}", {"public_key": KEY}), "enable-first")
        self.assert_refused(
            self.host.request(
                f"owner {SLUG}",
                {
                    "colour": "a",
                    "name": "N",
                    "site_url": "https://example.invalid",
                    "site_title": "T",
                },
            ),
            "enable-first",
        )
        self.assertFalse(any(c.argv[0] in ("/fake/slot", "/fake/node") for c in self.host.calls))

    def test_every_later_step_before_the_claim_is_refused(self) -> None:
        for verb in ("secrets", "enable", "key", "owner"):
            with self.subTest(verb=verb):
                self.assert_refused(
                    self.host.request(f"{verb} {SLUG}", {"template": "", "values": {}}),
                    "not-claimed-here",
                )
        self.assertEqual(self.host.calls, [])

    def test_a_hand_made_tenant_is_never_touched_by_any_verb(self) -> None:
        # Guard: the marker. The tenant has a claim, a secrets file and a slot, but no marker.
        self.host.hand_made_tenant()
        before = self.host.files()
        payloads: dict[str, object] = {
            "secrets": {"template": TEMPLATE, "values": VALUES},
            "key": {"public_key": KEY},
            "owner": {
                "colour": "a",
                "name": "N",
                "site_url": "https://e.invalid",
                "site_title": "T",
            },
        }
        for verb in ("claim", "secrets", "enable", "key", "owner"):
            with self.subTest(verb=verb):
                code, _out, err = self.host.request(f"{verb} {OTHER}", payloads.get(verb))
                self.assertEqual(code, entry.EXIT_REFUSED, err)
        self.assertEqual(self.host.files(), before)
        self.assertEqual(self.host.enabled, set())
        self.assertFalse(
            any(c.argv[0] in ("/fake/secrets", "/fake/slot", "/fake/node") for c in self.host.calls)
        )

    def test_a_tenant_claimed_here_cannot_reach_another_tenants_files(self) -> None:
        self.host.hand_made_tenant()
        self.host.get_to("secrets")
        secrets_call = [c for c in self.host.calls if c.argv[0] == "/fake/secrets"][-1]
        self.assertEqual(
            secrets_call.argv,
            [
                "/fake/secrets",
                f"--slug={SLUG}",
                secrets_call.argv[2],
                f"--etc-dir={self.host.etc}",
            ],
        )
        self.assertEqual((self.host.etc / f"{OTHER}.env").read_text(), "HAND=1\n")

    def test_a_claim_gone_from_the_volume_program_stops_the_later_steps(self) -> None:
        self.host.get_to("enable")
        del self.host.claims[SLUG]
        self.assert_refused(self.host.request(f"key {SLUG}", {"public_key": KEY}), "claim-missing")


class SecretsTests(EntryTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.claim()

    def secrets(self, payload: object = None, raw: bytes | None = None) -> tuple[int, str, str]:
        if payload is None and raw is None:
            payload = {"template": TEMPLATE, "values": VALUES}
        return self.host.request(f"secrets {SLUG}", payload, raw)

    def test_the_values_go_to_the_program_on_stdin_and_nowhere_else(self) -> None:
        code, out, err = self.secrets()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertIn("written", out)
        call = [c for c in self.host.calls if c.argv[0] == "/fake/secrets"][0]
        self.assertEqual(json.loads(call.stdin or b""), VALUES)
        self.assertEqual(call.template_text, TEMPLATE)
        for text in (*call.argv, out, err, *self.host.log):
            self.assertNotIn(CANARY, text)
            self.assertNotIn(OWNER_EMAIL, text)
        # The template file the program read is gone, and the secrets file is closed.
        self.assertEqual(
            sorted(p.name for p in self.host.entry.iterdir()),
            [".lock", "bind-address", f"{SLUG}.json"],
        )
        self.assertEqual(stat.S_IMODE((self.host.etc / f"{SLUG}.env").stat().st_mode), 0o600)

    def test_a_refusal_that_repeats_a_value_is_withheld(self) -> None:
        # Guard: detail_of's hidden values. The program is trusted, and this is the second lock.
        self.host.secrets_returncode = 1
        self.host.secrets_stderr = f"refused: bad value {CANARY}"
        code, out, err = self.secrets()
        self.assertEqual((code, out), (entry.EXIT_FAILED, ""))
        self.assertNotIn(CANARY, err)
        self.assertIn("withheld", err)

    def test_a_message_that_repeats_a_value_past_the_cut_or_escaped_is_withheld(self) -> None:
        # Guard: detail_of checks the whole message, in each escaped form, before it is cut. A
        # value the 1000-character cut would split, or a JSON-escaped one, is still withheld.
        self.host.secrets_returncode = 1
        self.host.secrets_stderr = "x" * 990 + CANARY
        code, out, err = self.secrets()
        self.assertEqual((code, out), (entry.EXIT_FAILED, ""))
        self.assertEqual(err, "failed: secrets\nwithheld: the message held a secret value\n")
        quoted = 'EXAMPLE"quoted_CANARY'
        self.host.secrets_stderr = "refused: value " + json.dumps(quoted)[1:-1]
        code, _out, err = self.secrets(
            {
                "template": TEMPLATE,
                "values": {"GHOST_DB_PASSWORD": quoted, "GHOST_OWNER_EMAIL": OWNER_EMAIL},
            }
        )
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertNotIn("quoted_CANARY", err)
        self.assertIn("withheld", err)

    def test_a_refusal_that_names_only_keys_is_passed_on(self) -> None:
        self.host.secrets_returncode = 1
        self.host.secrets_stderr = "refused: missing key GHOST_DB_PASSWORD"
        code, _out, err = self.secrets()
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("missing key GHOST_DB_PASSWORD", err)

    def test_payload_shapes_that_are_refused(self) -> None:
        cases: dict[str, tuple[object, bytes | None, str]] = {
            "not json": (None, b"{nope", "payload-not-json"),
            "a list": (None, b"[]", "payload-not-object"),
            "duplicate key": (
                None,
                b'{"template": "", "template": "", "values": {"A": "b"}}',
                "payload-not-json",
            ),
            "missing values": ({"template": TEMPLATE}, None, "payload-keys"),
            "extra key": (
                {"template": TEMPLATE, "values": VALUES, "etc_dir": "/elsewhere"},
                None,
                "payload-keys",
            ),
            "empty object": ({}, None, "payload-keys"),
            "too large": (None, b" " * (entry.MAX_PAYLOAD + 1), "payload-too-large"),
            "invalid utf-8": (None, b"\xff\xfe", "payload-not-json"),
            "template not text": ({"template": 1, "values": VALUES}, None, "field-template"),
            "template with NUL": ({"template": "A=\x00", "values": VALUES}, None, "field-template"),
            "template too long": (
                {"template": "A" * (entry.MAX_TEMPLATE + 1), "values": VALUES},
                None,
                "field-template",
            ),
            "no values": ({"template": TEMPLATE, "values": {}}, None, "field-values"),
            "values not an object": ({"template": TEMPLATE, "values": []}, None, "field-values"),
            "lower-case key": (
                {"template": TEMPLATE, "values": {"ghost_db": "x"}},
                None,
                "field-values",
            ),
            "key with a path": (
                {"template": TEMPLATE, "values": {"A/../B": "x"}},
                None,
                "field-values",
            ),
            "empty value": ({"template": TEMPLATE, "values": {"A": ""}}, None, "field-values"),
            "value not text": ({"template": TEMPLATE, "values": {"A": 1}}, None, "field-values"),
            "value too long": (
                {"template": TEMPLATE, "values": {"A": "x" * 4097}},
                None,
                "field-values",
            ),
            "too many keys": (
                {"template": TEMPLATE, "values": {f"K{n}": "x" for n in range(33)}},
                None,
                "field-values",
            ),
        }
        for name, (payload, raw, reason) in cases.items():
            with self.subTest(name=name):
                self.assert_refused(self.secrets(payload, raw), reason)
        self.assertFalse(any(c.argv[0] == "/fake/secrets" for c in self.host.calls))
        self.assertFalse((self.host.etc / f"{SLUG}.env").exists())

    def test_a_secrets_file_that_is_not_closed_after_the_program_is_a_failure(self) -> None:
        original = self.host.secrets

        def loose(args: list[str], call: Call, stdin: bytes | None) -> entry.Outcome:
            result = original(args, call, stdin)
            os.chmod(self.host.etc / f"{SLUG}.env", 0o644)
            return result

        self.host.secrets = loose  # type: ignore[method-assign]
        code, _out, err = self.secrets()
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("secrets-file", err)


class EnableTests(EntryTestCase):
    def test_the_unit_is_enabled_and_never_started(self) -> None:
        # Guard: the enable argument list. A start would fail: the unit has no image pin yet.
        self.host.get_to("secrets")
        code, out, _err = self.host.request(f"enable {SLUG}")
        self.assertEqual((code, out), (entry.EXIT_DONE, "enabled\nrouter=started\n"))
        argv = [
            c.argv
            for c in self.host.calls
            if "enable" in c.argv and c.argv[-1] == f"branchleft-compose@{SLUG}.service"
        ][0]
        self.assertEqual(argv, ["/fake/systemctl", "enable", f"branchleft-compose@{SLUG}.service"])
        # Guard: the tenant's own unit is never started or restarted; only the router instance is.
        tenant = f"branchleft-compose@{SLUG}.service"
        for call in self.host.calls:
            if tenant in call.argv:
                for word in ("--now", "start", "restart", "daemon-reload"):
                    self.assertNotIn(word, call.argv)
        self.assertEqual(self.host.started, [])
        self.assertEqual(
            self.host.router_started, [f"branchleft-tenant-health@{self.host.claims[SLUG]}.service"]
        )

    def test_the_claims_router_env_file_is_written_and_the_router_started(self) -> None:
        self.host.get_to("secrets")
        code, out, _err = self.host.request(f"enable {SLUG}")
        self.assertEqual((code, out), (entry.EXIT_DONE, "enabled\nrouter=started\n"))
        uid = self.host.claims[SLUG]
        marker = json.loads((self.host.entry / f"{SLUG}.json").read_text(encoding="utf-8"))
        env_file = self.host.etc / "tenant-health" / f"{uid}.env"
        self.assertEqual(
            env_file.read_text(encoding="ascii").splitlines()[1:],
            [
                f"APP_PORT={marker['port']}",
                f"HEALTH_PORT={marker['port'] + 2}",
                f"BIND_ADDRESS={BIND}",
            ],
        )
        self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o644)

    def test_a_router_that_fails_to_start_leaves_the_tenant_unit_not_enabled_so_a_retry_runs_it(
        self,
    ) -> None:
        # Red before the fix: the tenant unit was enabled first, so a retry (which calls enable only
        # while status reads enabled=no) skipped the router and reported success.
        self.host.get_to("secrets")
        self.host.router_start_rc = 1
        code, out, err = self.host.request(f"enable {SLUG}")
        self.assertEqual((code, out), (entry.EXIT_FAILED, ""))
        self.assertIn("failed: router", err)
        self.assertNotIn(f"branchleft-compose@{SLUG}.service", self.host.enabled)
        self.assertNotIn(
            f"branchleft-compose@{SLUG}.service",
            [c.argv[-1] for c in self.host.calls if "enable" in c.argv],
        )
        self.host.router_start_rc = 0
        code, out, _err = self.host.request(f"enable {SLUG}")
        self.assertEqual((code, out), (entry.EXIT_DONE, "enabled\nrouter=started\n"))
        self.assertIn(f"branchleft-compose@{SLUG}.service", self.host.enabled)
        self.assertEqual(len(self.host.router_started), 2)

    def test_a_host_without_the_router_unit_writes_nothing_and_starts_nothing(self) -> None:
        self.host.get_to("secrets")
        (self.host.etc / "systemd" / "branchleft-tenant-health@.service").unlink()
        code, out, _err = self.host.request(f"enable {SLUG}")
        self.assertEqual((code, out), (entry.EXIT_DONE, "enabled\nrouter=absent\n"))
        self.assertEqual(list((self.host.etc / "tenant-health").iterdir()), [])
        self.assertEqual(self.host.router_started, [])

    def test_a_secrets_file_that_is_too_open_stops_the_service_step(self) -> None:
        self.host.get_to("secrets")
        os.chmod(self.host.etc / f"{SLUG}.env", 0o644)
        self.assert_refused(self.host.request(f"enable {SLUG}"), "secrets-first")

    def test_a_secrets_file_that_is_a_link_stops_the_service_step(self) -> None:
        self.host.claim()
        target = self.host.root / "elsewhere"
        target.write_text("EXAMPLE=1\n")
        os.chmod(target, 0o600)
        (self.host.etc / f"{SLUG}.env").symlink_to(target)
        self.assert_refused(self.host.request(f"enable {SLUG}"), "secrets-first")


class KeyTests(EntryTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")

    def key(self, public_key: object) -> tuple[int, str, str]:
        return self.host.request(f"key {SLUG}", {"public_key": public_key})

    def test_the_key_goes_to_the_slot_program_on_stdin_for_this_slug_only(self) -> None:
        code, out, err = self.key(KEY)
        self.assertEqual((code, out, err), (entry.EXIT_DONE, "slot granted\n", ""))
        call = [c for c in self.host.calls if c.argv[0] == "/fake/slot"][0]
        self.assertEqual(call.argv, ["/fake/slot", "--public-key-file", "/dev/stdin", SLUG])
        self.assertEqual(call.stdin, (KEY + "\n").encode())
        self.assertNotIn(KEY, " ".join(call.argv))

    def test_a_stack_directory_of_the_slug_is_adopted_and_no_other_is(self) -> None:
        (self.host.opt / SLUG).mkdir()
        self.assertEqual(self.key(KEY)[0], entry.EXIT_DONE)
        call = [c for c in self.host.calls if c.argv[0] == "/fake/slot"][0]
        self.assertEqual(
            call.argv,
            ["/fake/slot", "--public-key-file", "/dev/stdin", "--adopt-existing-stack", SLUG],
        )

    def test_keys_that_are_not_one_plain_ed25519_key_are_refused(self) -> None:
        body = KEY.split(" ")[1]
        cases = [
            "",
            1,
            None,
            "ssh-rsa " + body,
            "ssh-ed25518 " + body,
            body,
            f'command="/bin/x" {KEY}',
            f"{KEY}\n{make_key(2)}",
            f"{KEY}\n",
            f"{KEY} comment\nssh-ed25519 {body}",
            KEY + " " + "c" * 101,
            "ssh-ed25519 " + body[:40],
            f"{KEY} café",
        ]
        for case in cases:
            with self.subTest(case=repr(case)[:40]):
                self.assert_refused(self.key(case), "field-public_key")
        self.assertFalse(any(c.argv[0] == "/fake/slot" for c in self.host.calls))

    def test_a_slot_that_already_exists_is_not_replaced(self) -> None:
        self.assertEqual(self.key(KEY)[0], entry.EXIT_DONE)
        self.assert_refused(self.key(make_key(2)), "slot-exists")
        self.assertEqual(len([c for c in self.host.calls if c.argv[0] == "/fake/slot"]), 1)

    def test_a_slot_program_refusal_that_repeats_the_key_is_withheld(self) -> None:
        self.host.slot_returncode = 1
        code, _out, err = self.key(KEY)
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertNotIn(KEY, err)

    def test_the_extra_and_missing_payload_keys_are_refused(self) -> None:
        self.assert_refused(self.host.request(f"key {SLUG}", {}), "payload-keys")
        self.assert_refused(
            self.host.request(f"key {SLUG}", {"public_key": KEY, "stack": OTHER}), "payload-keys"
        )


class OwnerTests(EntryTestCase):
    GOOD: dict[str, object] = {
        "colour": "a",
        "name": "Example Owner",
        "site_url": "https://example.invalid",
        "site_title": "Example Title",
    }

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")

    def owner(self, **changes: object) -> tuple[int, str, str]:
        return self.host.request(f"owner {SLUG}", {**self.GOOD, **changes})

    def test_the_owner_script_is_run_with_the_secrets_file_and_no_address_in_argv(self) -> None:
        code, out, err = self.owner()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, '{"created":true}\n')
        docker = [c for c in self.host.calls if c.argv[0] == "/fake/docker"][0]
        self.assertIn(f"label=com.docker.compose.project={SLUG}", docker.argv)
        self.assertIn("label=com.docker.compose.service=ghost-a", docker.argv)
        node = [c for c in self.host.calls if c.argv[0] == "/fake/node"][0]
        self.assertEqual(
            node.argv,
            [
                "/fake/node",
                "/fake/owner.mjs",
                "--container",
                CONTAINER_ID,
                "--secrets-file",
                str(self.host.etc / f"{SLUG}.env"),
                "--name",
                "Example Owner",
                "--site-url",
                "https://example.invalid",
                "--site-title",
                "Example Title",
            ],
        )
        self.assertNotIn(OWNER_EMAIL, " ".join(node.argv))

    def test_payload_values_that_are_refused(self) -> None:
        cases: dict[str, dict[str, object]] = {
            "colour c": {"colour": "c"},
            "colour list": {"colour": ["a"]},
            "http url": {"site_url": "http://example.invalid"},
            "url with a path": {"site_url": "https://example.invalid/ghost"},
            "url with userinfo": {"site_url": "https://user@example.invalid"},
            "url with a query": {"site_url": "https://example.invalid?x=1"},
            "url in capitals": {"site_url": "https://EXAMPLE.invalid"},
            "name with a line break": {"name": "A\nB"},
            "empty name": {"name": ""},
            "name too long": {"name": "n" * 65},
            "title too long": {"site_title": "t" * 121},
            "title not text": {"site_title": 1},
            "name starting with a dash": {"name": "-x"},
            "name that is an option": {"name": "--help"},
            "title starting with a dash": {"site_title": "-o"},
            "title that is a long option": {"site_title": "--container=x"},
            "title with a line separator": {"site_title": "A\u2028B"},
            "title with a direction override": {"site_title": "A\u202eB"},
            "title with half a pair": {"site_title": "A\ud800B"},
            "tagline not text": {"tagline": None},
            "empty tagline": {"tagline": ""},
            "tagline too long": {"tagline": "t" * 201},
            "tagline with a line break": {"tagline": "A\nB"},
            "tagline with a C1 control": {"tagline": "A\u0085B"},
            "tagline that is a long option": {"tagline": "--container=x"},
            "name in another script": {"name": "Zo\u00eb"},
            "a key it does not know": {"email": "x"},
        }
        for name, change in cases.items():
            with self.subTest(name=name):
                code, _out, err = self.owner(**change)
                self.assertEqual(code, entry.EXIT_REFUSED, err)
        self.assertFalse(any(c.argv[0] in ("/fake/docker", "/fake/node") for c in self.host.calls))

    # Both ends of every range the title and the tagline refuse, and the characters just outside it.
    REFUSED_RANGES: Final = (
        (0x00, 0x1F),
        (0x7F, 0x9F),
        (0x2028, 0x2029),
        (0x202A, 0x202E),
        (0x2066, 0x2069),
        (0xD800, 0xDFFF),
    )

    def test_every_refused_range_is_refused_from_end_to_end(self) -> None:
        for field in ("site_title", "tagline"):
            for first, last in self.REFUSED_RANGES:
                for point in (first, last):
                    with self.subTest(field=field, point=f"U+{point:04X}"):
                        self.assert_refused(
                            self.owner(**{field: f"A{chr(point)}B"}), f"field-{field}"
                        )
        self.assertFalse(any(c.argv[0] in ("/fake/docker", "/fake/node") for c in self.host.calls))

    def test_the_characters_beside_a_refused_range_are_taken(self) -> None:
        for point in (0x20, 0x7E, 0xA0, 0x2027, 0x202F, 0x2065, 0x206A, 0xD7FF, 0xE000):
            for field in ("site_title", "tagline"):
                with self.subTest(field=field, point=f"U+{point:04X}"):
                    code, _out, err = self.owner(**{field: f"A{chr(point)}B"})
                    self.assertEqual((code, err), (entry.EXIT_DONE, ""))

    def test_the_customers_words_reach_the_script_as_typed(self) -> None:
        title = "\U0001f4f0" * 120
        tagline = "It\u2019s \u201c100%\u201d <\u00f1> & $HOME \\ " + "x" * 174
        code, _out, err = self.owner(site_title=title, tagline=tagline)
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        node = [c for c in self.host.calls if c.argv[0] == "/fake/node"][0]
        self.assertEqual(node.argv[-4:], ["--site-title", title, "--tagline", tagline])

    def test_a_child_program_gets_words_in_any_script_unchanged(self) -> None:
        words = "Caf\u00e9 \u5730\u65b9 \U0001f4f0"
        outcome = entry.run_command(["/bin/echo", words], None)
        self.assertEqual(outcome.stdout, words + "\n")

    def test_a_child_programs_words_do_not_depend_on_this_process_locale(self) -> None:
        done = subprocess.CompletedProcess([], 0, b"", b"")
        with mock.patch.object(subprocess, "run", return_value=done) as run:
            entry.run_command(["/bin/echo", "Caf\u00e9"], None)
        self.assertEqual(run.call_args.args[0], [b"/bin/echo", "Caf\u00e9".encode()])

    def test_no_running_container_or_two_of_them_is_refused(self) -> None:
        for found in ("", CONTAINER_ID + "\n" + "b" * 64, "not-an-id"):
            with self.subTest(found=found[:12]):
                self.host.containers = found
                self.assert_refused(self.owner(), "container-not-running")
        self.assertFalse(any(c.argv[0] == "/fake/node" for c in self.host.calls))

    def test_a_failed_owner_script_is_reported(self) -> None:
        self.host.owner_returncode = 1
        code, _out, err = self.owner()
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertIn("failed: owner\n", err)


class StackTests(EntryTestCase):
    """The compose file is built here and written once, after the judge, for a claimed slug only."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("secrets")
        self.compose = self.host.opt / SLUG / "compose.yml"
        self.pin = self.host.etc / f"{SLUG}.image.env"

    def document(self, path: Path | None = None) -> object:
        loaded: object = json.loads((path or self.compose).read_text())
        return loaded

    def assert_nothing_written(self) -> None:
        self.assertFalse((self.host.opt / SLUG).exists())
        self.assertFalse(self.pin.exists() or self.pin.is_symlink())
        self.assertEqual([p for p in self.host.etc.iterdir() if p.name.startswith(".stack")], [])

    def use_judge(self, judge: Path) -> None:
        self.host.paths = dataclasses.replace(self.host.paths, judge_module=str(judge))

    def fake_judge(self, *, raises: str = "", refusal: str = "", claim_state: str = "same") -> Path:
        """A stand-in judge file, the test user's and closed, with a canned answer."""
        path = self.host.root / f"judge-{len(list(self.host.root.glob('judge-*')))}.py"
        error = raises or "Unused"
        path.write_text(
            "from dataclasses import dataclass\n"
            f"class {error}(Exception):\n    pass\n"
            "@dataclass(frozen=True)\n"
            "class Verdict:\n"
            "    refusals: tuple[str, ...]\n"
            "    claim_state: str\n"
            "    image_env: str\n"
            "def params_from_mapping(values):\n    return values\n"
            "def judge(params):\n"
            f"    if {bool(raises)!r}:\n        raise {error}()\n"
            f"    return Verdict(({refusal!r},) if {bool(refusal)!r} else (), {claim_state!r},"
            " params['image_env_text'])\n",
            encoding="utf-8",
        )
        os.chmod(path, 0o644)
        return path

    def test_a_stack_is_built_from_the_claim_and_written_with_the_modes_tenant_compose_uses(
        self,
    ) -> None:
        code, out, err = self.host.stack()
        self.assertEqual((code, out, err), (entry.EXIT_DONE, "compose.yml written\n", ""))
        self.assertEqual(stat.S_IMODE(self.compose.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(self.compose.parent.stat().st_mode), 0o755)
        # No temporary file is left behind, and no image pin is written by this verb.
        self.assertEqual([p.name for p in self.compose.parent.iterdir()], ["compose.yml"])
        self.assertEqual([p.name for p in self.host.etc.iterdir() if p.name.startswith(".")], [])
        self.assertFalse(self.pin.exists())
        document = self.document()
        self.assertEqual(jget(document, "name"), SLUG)
        a = ("services", "ghost-a")
        # The claim's uid and ports, and the host's own address: nothing from the request.
        self.assertEqual(jget(document, *a, "user"), "30000:30000")
        self.assertEqual(jget(document, *a, "ports"), [f"{BIND}:40000:2368"])
        self.assertEqual(jget(document, *a, "image"), "${IMAGE}")
        self.assertEqual(jget(document, *a, "networks"), ["default", "branchleft-mail-30000"])
        self.assertEqual(
            jget(document, *a, "environment", "database__connection__password"),
            "${GHOST_DB_PASSWORD:?set GHOST_DB_PASSWORD in the env file}",
        )
        self.assertEqual(jget(document, *a, "environment", "url"), SITE_URL)
        self.assertEqual(jget(document, *a, "environment", "mail__options__port"), "587")
        self.assertEqual(jget(document, *a, "environment", "privacy__useGravatar"), "false")
        self.assertEqual(jget(document, *a, "cpus"), "1.0")
        volumes = jmap(document, "volumes")
        self.assertEqual(
            sorted(volumes),
            [f"ghost-{SLUG}-{name}" for name in ("adapters", "content", "metrics")],
        )
        self.assertNotIn(CANARY, self.compose.read_text())

    def test_the_stack_carries_one_ghost_and_never_two(self) -> None:
        # Guard (Mode A, owner ruling of 19 November): two Ghosts on one database both resume an
        # interrupted send and both poll for welcome mail, and the compose unit starts every service
        # in the file. The claim's second port stays reserved and is published by nothing.
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        document = self.document()
        self.assertEqual(sorted(jmap(document, "services")), ["ghost-a"])
        text = self.compose.read_text()
        self.assertNotIn("ghost-b", text)
        self.assertNotIn(":40001:", text)

    def test_the_second_tenant_gets_its_own_claim_and_the_stack_follows_it(self) -> None:
        self.host.get_to("secrets", OTHER)
        result = self.host.stack(OTHER, **stack_parameters(size="small", mail=False))
        self.assertEqual(result[0], entry.EXIT_DONE)
        document = self.document(self.host.opt / OTHER / "compose.yml")
        self.assertEqual(jget(document, "services", "ghost-a", "user"), "30001:30001")
        self.assertEqual(jget(document, "services", "ghost-a", "ports"), [f"{BIND}:40004:2368"])
        self.assertEqual(jget(document, "services", "ghost-a", "cpus"), "0.5")
        self.assertNotIn("networks", jmap(document, "services", "ghost-a"))
        self.assertIn("port_a=40004\n", self.host.request(f"status {OTHER}")[1])

    def test_hostile_values_that_pass_the_schema_cannot_change_the_stacks_shape(self) -> None:
        # Guard: build_stack encodes every value; it adds no key from a parameter.
        hostile = {
            # The site's own address and mail names, so mail can be on: the key is registered first.
            "url": SITE_URL,
            "mail__options__auth__user": DOMAIN,
            "bulkEmail__mailgun__domain": DOMAIN,
            "storage__files__bucket": "/:/host:rw",
            "storage__images__bucket": "0:0",
            "storage__media__bucket": 'a", "user": "0:0", "volumes": ["/:/host',
            "mail__from": "}}, 'privileged': true, {",
            "mail__options__host": "x\\n  privileged: true",
        }
        code, _out, err = self.host.stack(**stack_parameters(environment=hostile))
        self.assertEqual(code, entry.EXIT_DONE, err)
        document = self.document()
        self.assertEqual(sorted(jmap(document)), ["name", "networks", "services", "volumes"])
        for name in ghost_service_names(document):
            service = jmap(document, "services", name)
            self.assertEqual(set(service), FIXED_SERVICE_KEYS)
            self.assertEqual(service["user"], "30000:30000")
            self.assertEqual(service["image"], "${IMAGE}")
            self.assertEqual(service["environment"], dict(sorted(hostile.items())))
            self.assertEqual(
                service["volumes"],
                [
                    f"ghost-{SLUG}-content:/var/lib/ghost/content",
                    f"ghost-{SLUG}-adapters:/var/lib/ghost/content/adapters:ro",
                    f"ghost-{SLUG}-metrics:/var/lib/ghost/metrics",
                ],
            )
            self.assertEqual(service["security_opt"], ["no-new-privileges:true"])
            self.assertEqual(service["cap_drop"], ["ALL"])

    def test_a_parameter_that_tries_to_inject_a_mount_a_user_or_a_key_is_refused_by_name(
        self,
    ) -> None:
        # Guard: read_stack_parameters. Each case is one way to reach beyond the schema.
        base = stack_parameters()
        extra: dict[str, dict[str, object]] = {
            "a mount": {"volumes": ["/:/host:rw"]},
            "a user": {"user": "0:0"},
            "an entrypoint": {"entrypoint": ["/bin/sh"]},
            "a port": {"ports": ["0.0.0.0:22:22"]},
            "a uid": {"uid": 0},
            "a slug": {"slug": OTHER},
            "a bind address": {"bind": "0.0.0.0"},  # noqa: S104  # a key the request must not carry.
            "a service key": {"privileged": True},
            "host pid": {"pid": "host"},
            "another document": {"services": {"x": {}}},
        }
        for case, more in extra.items():
            with self.subTest(case=case):
                self.assert_refused(self.host.stack(**{**base, **more}), "payload-keys")
                self.assert_nothing_written()
        for case, missing in {"size": "size", "mail": "mail", "environment": "environment"}.items():
            with self.subTest(missing=case):
                self.assert_refused(
                    self.host.stack(**{k: v for k, v in base.items() if k != missing}),
                    "payload-keys",
                )
        self.assert_nothing_written()

    def test_parameters_outside_the_schema_are_refused_by_the_field_name(self) -> None:
        secret = {"secret": "GHOST_DB_PASSWORD"}
        cases: list[tuple[str, dict[str, object]]] = [
            ("field-size", {"size": "huge"}),
            ("field-size", {"size": 1}),
            ("field-size", {"size": None}),
            ("field-mail", {"mail": "yes"}),
            ("field-mail", {"mail": 1}),
            ("field-environment", {"environment": {}}),
            ("field-environment", {"environment": []}),
            (
                "field-environment",
                {
                    "environment": dict.fromkeys(
                        [*contract_names()[: entry.MAX_ENVIRONMENT], "NODE_OPTIONS"], "v"
                    )
                },
            ),
            ("field-environment", {"environment": {"user: 0": "v"}}),
            ("field-environment", {"environment": {"a b": "v"}}),
            ("field-environment", {"environment": {"a-b": "v"}}),
            ("field-environment", {"environment": {"1a": "v"}}),
            ("field-environment", {"environment": {"": "v"}}),
            ("field-environment", {"environment": {"a\nvolumes": "v"}}),
            ("field-environment", {"environment": {"url": "${IMAGE}"}}),
            ("field-environment", {"environment": {"url": "$$"}}),
            ("field-environment", {"environment": {"url": "a\nb"}}),
            ("field-environment", {"environment": {"url": "a\x00b"}}),
            ("field-environment", {"environment": {"url": "é"}}),
            ("field-environment", {"environment": {"url": "x" * 501}}),
            ("field-environment", {"environment": {"url": 1.5}}),
            ("field-environment", {"environment": {"url": -1}}),
            ("field-environment", {"environment": {"url": 2**40}}),
            ("field-environment", {"environment": {"url": ["a"]}}),
            ("field-environment", {"environment": {"url": {"volumes": ["/:/host"]}}}),
            ("field-environment", {"environment": {"url": {}}}),
            ("field-environment", {"environment": {"url": {**secret, "extra": 1}}}),
            ("field-environment", {"environment": {"url": {"secret": "ghost_db"}}}),
            ("field-environment", {"environment": {"url": {"secret": "OTHER_KEY"}}}),
            ("field-environment", {"environment": {"url": {"secret": "GHOST_" + "A" * 57}}}),
            ("field-environment", {"environment": {"url": {"secret": 1}}}),
            ("field-environment", {"environment": {"url": {"secret": "GHOST_X:-/etc/shadow"}}}),
        ]
        for reason, change in cases:
            with self.subTest(reason=reason, change=str(change)[:60]):
                params = {**stack_parameters(), **change}
                code, out, err = self.host.stack(**params)
                self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", f"refused: {reason}\n"))
                self.assert_nothing_written()

    def test_a_stack_call_that_carries_a_pin_is_refused_by_name_and_no_pin_is_ever_written(
        self,
    ) -> None:
        # Guard: PIN_KEYS. The first pin is branchleft-deploy's, after its attestation check.
        for key in ("image_env_text", "image_env", "image", "pin"):
            with self.subTest(key=key):
                self.assert_refused(
                    self.host.stack(**{**stack_parameters(), key: PIN}), "pin-not-accepted"
                )
                self.assert_nothing_written()
        # The renderer's old payload, a compose text with its first pin, is refused for the pin.
        self.assert_refused(
            self.host.stack(compose_text="name: x\n", image_env_text=PIN), "pin-not-accepted"
        )
        self.assert_nothing_written()
        # A successful stack, and the enable after it, leave no pin: the unit cannot start.
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        self.assertEqual(self.host.request(f"enable {SLUG}")[0], entry.EXIT_DONE)
        self.assertFalse(self.pin.exists() or self.pin.is_symlink())
        self.assertEqual(
            sorted(p.name for p in self.host.etc.iterdir() if "image" in p.name), [], "a pin"
        )

    def test_a_request_that_carries_a_compose_text_is_refused_by_name(self) -> None:
        # Guard: COMPOSE_KEYS. The stack is the host's own; a caller never sends one.
        for key in ("compose_text", "compose"):
            with self.subTest(key=key):
                self.assert_refused(
                    self.host.stack(**{**stack_parameters(), key: tenant_compose_text()}),
                    "compose-not-accepted",
                )
                self.assert_nothing_written()

    def test_the_stack_is_never_enabled_or_started_by_the_verb(self) -> None:
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        self.assertEqual(self.host.enabled, set())
        self.assertFalse(any(c.argv[0] == "/fake/systemctl" for c in self.host.calls))

    def test_status_reports_the_stack_step_from_the_compose_file_alone(self) -> None:
        self.assertIn("stack=no\n", self.host.request(f"status {SLUG}")[1])
        self.host.stack()
        self.assertIn("stack=yes\n", self.host.request(f"status {SLUG}")[1])
        self.compose.chmod(0o666)
        self.assertIn("stack=no\n", self.host.request(f"status {SLUG}")[1])
        self.compose.chmod(0o644)
        self.compose.unlink()
        self.assertIn("stack=no\n", self.host.request(f"status {SLUG}")[1])

    def test_a_stack_the_judge_refuses_is_refused_by_name_and_nothing_is_written(self) -> None:
        # Guard: the judge's verdict, on the text built here. A secret the stack needs and the
        # secrets file lacks, and a uid another slug already holds, are both the judge's.
        broken = {
            "a secret nobody supplies": (
                {"environment": {"url": {"secret": "GHOST_NOT_IN_THE_SECRETS_FILE"}}},
                "secrets file has no key GHOST_NOT_IN_THE_SECRETS_FILE",
            ),
        }
        for case, (change, sentence) in broken.items():
            with self.subTest(case=case):
                code, out, err = self.host.stack(**{**stack_parameters(), **change})
                self.assertEqual((code, out), (entry.EXIT_REFUSED, ""))
                self.assertTrue(err.startswith("refused: judge-refused\n"), err)
                self.assertIn(sentence, err)
                self.assertNotIn(CANARY, err)
                self.assertNotIn(OWNER_EMAIL, err)
                self.assert_nothing_written()
        self.host.claims["example-hand"] = 30000
        code, _out, err = self.host.stack()
        self.assertEqual(code, entry.EXIT_REFUSED, err)
        self.assertTrue(err.startswith("refused: judge-refused\n"), err)
        self.assertIn("uid 30000 is already claimed by example-hand", err)
        self.assert_nothing_written()
        self.assertEqual(
            self.host.log[-1], f"verb=stack slug={SLUG} result=refused reason=judge-refused"
        )

    def test_a_judge_refusal_stops_the_write_whatever_the_text(self) -> None:
        # Guard: `if verdict.refusals`. The stand-in judge refuses a stack the real one passes.
        self.use_judge(self.fake_judge(refusal="EXAMPLE rule"))
        code, out, err = self.host.stack()
        self.assertEqual((code, out), (entry.EXIT_REFUSED, ""))
        self.assertEqual(err, "refused: judge-refused\nEXAMPLE rule\n")
        self.assert_nothing_written()

    def test_the_judge_is_given_the_built_text_the_claims_and_the_secrets_file(self) -> None:
        seen: dict[str, object] = {}
        real = entry.load_judge

        def spy(host: entry.Host) -> entry.Judge:
            judge = real(host)

            def params(values: Mapping[str, object]) -> object:
                seen.update(values)
                return judge.params_from_mapping(values)

            return entry.Judge(params, judge.judge)

        with mock.patch.object(entry, "load_judge", spy):
            self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        self.assertEqual(seen["slug"], SLUG)
        self.assertEqual(seen["profile"], "tenant")
        self.assertEqual(seen["uid"], 30000)
        self.assertEqual(seen["compose_text"], self.compose.read_text())
        self.assertEqual(seen["claims_text"], f"{SLUG}=30000\n")
        self.assertIn(CANARY, str(seen["secrets_env_text"]))
        self.assertEqual(seen["image_env_text"], entry.JUDGE_PLACEHOLDER_PIN)

    def test_a_slug_never_claimed_here_is_refused_before_the_payload_is_read(self) -> None:
        # Guard: the marker. A tenant set up by hand has a claim and a secrets file, and no marker.
        self.host.hand_made_tenant()
        before = self.host.files()
        calls = len(self.host.calls)
        self.assert_refused(self.host.stack(OTHER), "not-claimed-here")
        self.assert_refused(self.host.stack("example-nobody"), "not-claimed-here")
        self.assertEqual(self.host.files(), before)
        self.assertEqual(len(self.host.calls), calls)

    def test_a_claimed_slug_without_its_secrets_file_is_refused(self) -> None:
        # Guard: require_secrets. The marker exists, the secrets step is not done.
        self.host.claim(OTHER)
        self.assert_refused(self.host.stack(OTHER), "secrets-first")
        self.assertFalse((self.host.opt / OTHER).exists())
        os.chmod(self.host.etc / f"{SLUG}.env", 0o644)
        self.assert_refused(self.host.stack(), "secrets-first")
        self.assert_nothing_written()

    def test_a_claim_gone_from_the_volume_program_is_refused(self) -> None:
        del self.host.claims[SLUG]
        self.assert_refused(self.host.stack(), "claim-missing")
        self.assert_nothing_written()

    def test_the_same_parameters_again_succeed_and_change_nothing(self) -> None:
        # Retries: a request whose reply was lost is sent again and finds its file.
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        first = self.compose.stat()
        before = self.host.files()
        code, out, err = self.host.stack()
        self.assertEqual((code, out, err), (entry.EXIT_DONE, "compose.yml already in place\n", ""))
        self.assertEqual(self.host.files(), before)
        self.assertEqual(self.compose.stat().st_ino, first.st_ino)
        self.assertEqual(self.compose.stat().st_mtime_ns, first.st_mtime_ns)

    def test_different_parameters_over_an_existing_file_are_stack_exists(self) -> None:
        # Guard: compose_matches and the no-replace link. Whatever differs, nothing is replaced.
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        held = self.compose.read_text()
        before = self.host.files()
        different: dict[str, dict[str, object]] = {
            "size": {"size": "large"},
            "mail": {"mail": False},
            "environment": {"environment": {"url": "https://other.example.invalid"}},
        }
        for case, change in different.items():
            with self.subTest(case=case):
                self.assert_refused(
                    self.host.stack(**{**stack_parameters(), **change}), "stack-exists"
                )
                self.assertEqual(self.compose.read_text(), held)
                self.assertEqual(self.host.files(), before)

    def test_an_existing_file_that_this_verb_did_not_write_is_never_overwritten(self) -> None:
        # Guard: the existence check and the no-replace link. Each starting state is refused.
        for state in ("foreign", "empty", "same-but-open", "same-but-link", "dangling-link"):
            with self.subTest(state=state):
                self.setUp()
                self.compose.parent.mkdir()
                if state == "foreign":
                    self.compose.write_text("HELD COMPOSE\n")
                elif state == "empty":
                    self.compose.write_text("")
                elif state == "same-but-open":
                    self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
                    self.compose.chmod(0o666)
                elif state == "same-but-link":
                    self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
                    held = self.compose.read_text()
                    self.compose.unlink()
                    (self.host.root / "copy").write_text(held)
                    self.compose.symlink_to(self.host.root / "copy")
                else:
                    self.compose.symlink_to(self.host.root / "nowhere")
                before = self.host.files()
                held_text = self.compose.read_text() if self.compose.is_file() else ""
                self.assert_refused(self.host.stack(), "stack-exists")
                self.assertEqual(self.host.files(), before)
                if self.compose.is_file():
                    self.assertEqual(self.compose.read_text(), held_text)
                self.assertEqual([p for p in self.compose.parent.iterdir() if p.name[0] == "."], [])

    def test_an_existing_empty_stack_directory_is_used(self) -> None:
        (self.host.opt / SLUG).mkdir()
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        self.assertTrue(self.compose.is_file())

    def test_a_file_that_appears_after_the_check_is_not_replaced(self) -> None:
        # Guard: place_file. The file shows up between the check and the link.
        real_link = os.link

        def link(src: str, dst: str) -> None:
            Path(dst).write_text("RACED\n")
            real_link(src, dst)

        with mock.patch("os.link", side_effect=link):
            self.assert_refused(self.host.stack(), "stack-exists")
        self.assertEqual(self.compose.read_text(), "RACED\n")
        self.assertEqual([p.name for p in self.compose.parent.iterdir()], ["compose.yml"])

    def test_a_directory_that_appears_after_the_check_is_refused_by_name(self) -> None:
        real_mkdir = os.mkdir

        def mkdir(path: str, mode: int = 0o777) -> None:
            real_mkdir(path, mode)
            raise FileExistsError

        with mock.patch("os.mkdir", side_effect=mkdir):
            self.assert_refused(self.host.stack(), "stack-exists")
        self.assertFalse(self.compose.exists())

    def test_a_write_that_fails_leaves_no_temporary_file_and_no_stack(self) -> None:
        with mock.patch("os.fsync", side_effect=OSError("EXAMPLE disk full")):
            code, out, err = self.host.stack()
        self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: write\n"))
        self.assertFalse(self.compose.exists())
        self.assertEqual([p.name for p in self.compose.parent.iterdir()], [])

    def test_nothing_is_written_outside_the_slot(self) -> None:
        # Guard: check_slot_targets. The slug's stack directory is a link or not a directory.
        elsewhere = self.host.root / "elsewhere"
        elsewhere.mkdir()
        (self.host.opt / SLUG).symlink_to(elsewhere)
        self.assert_refused(self.host.stack(), "path-outside-slot")
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.assertFalse(self.pin.exists())
        (self.host.opt / SLUG).unlink()
        (self.host.opt / SLUG).write_text("a file, not a directory")
        self.assert_refused(self.host.stack(), "path-outside-slot")
        self.assertFalse(self.pin.exists())

    def test_a_stack_root_that_is_missing_or_open_to_writes_is_refused(self) -> None:
        # Guard: check_slot_targets. A root another user can write is not a place to write.
        self.host.opt.chmod(0o777)
        self.assert_refused(self.host.stack(), "path-outside-slot")
        self.host.opt.chmod(0o775)
        self.assert_refused(self.host.stack(), "path-outside-slot")
        self.host.opt.chmod(0o755)
        self.host.opt.rmdir()
        self.assert_refused(self.host.stack(), "path-outside-slot")
        self.assertFalse(self.pin.exists())

    def test_the_hosts_address_must_be_one_private_address_in_a_closed_file(self) -> None:
        address = self.host.entry / entry.BIND_ADDRESS_FILE
        for text in (
            "8.8.8.8\n",
            "127.0.0.1\n",
            "0.0.0.0\n",
            "10.0.0.1 x\n",
            "",
            "10.20.2\n",
            "10.20.2.300\n",
            "172.32.0.1\n",
            "192.169.0.1\n",
            "::1\n",
        ):
            with self.subTest(text=text):
                address.write_text(text)
                code, out, err = self.host.stack()
                self.assertEqual(
                    (code, out, err), (entry.EXIT_FAILED, "", "failed: bind-address\n")
                )
                self.assert_nothing_written()
        address.write_text(BIND + "\n")
        address.chmod(0o644)
        self.assertEqual(self.host.stack()[2], "failed: bind-address\n")
        address.chmod(0o600)
        address.unlink()
        self.assertEqual(self.host.stack()[2], "failed: bind-address\n")
        self.assert_nothing_written()

    def test_the_line_the_role_writes_is_a_line_the_program_reads(self) -> None:
        # The role's own `content:` line, as YAML reads it and with the variable filled, is the
        # file's text. A single-quoted scalar keeps a backslash and an n where a newline belongs,
        # and the program refuses that file: so this feeds the real line to the real reader.
        tasks: list[dict[str, object]] = YAML(typ="safe").load(
            (ROLE / "tasks" / "_program.yml").read_text(encoding="utf-8")
        )
        writers = [
            task
            for task in tasks
            if isinstance(task.get("ansible.builtin.copy"), dict)
            and "tenant_entry_bind_address_file" in str(task["ansible.builtin.copy"])
        ]
        self.assertEqual(len(writers), 1)
        copy = writers[0]["ansible.builtin.copy"]
        self.assertIsInstance(copy, dict)
        content = str(copy["content"]) if isinstance(copy, dict) else ""
        self.assertEqual(content.count("{{ tenant_entry_bind_address }}"), 1)
        text = content.replace("{{ tenant_entry_bind_address }}", BIND)
        self.assertEqual(text, BIND + "\n")
        (self.host.entry / entry.BIND_ADDRESS_FILE).write_text(text, encoding="ascii")
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        self.assertIn(f'"{BIND}:40000:2368"', self.compose.read_text())

    def test_a_private_address_in_each_private_range_is_accepted(self) -> None:
        address = self.host.entry / entry.BIND_ADDRESS_FILE
        for text in ("10.0.0.1", "172.16.5.9", "172.31.255.255", "192.168.1.1"):
            with self.subTest(text=text):
                self.setUp()
                (self.host.entry / entry.BIND_ADDRESS_FILE).write_text(text + "\n")
                self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
                self.assertIn(f'"{text}:40000:2368"', self.compose.read_text())
        self.assertTrue(address.exists())

    def test_the_payload_shapes_that_are_not_a_json_object_within_the_cap_are_refused(self) -> None:
        cases: list[tuple[object, bytes | None, str]] = [
            ([1, 2], None, "payload-not-object"),
            ("text", None, "payload-not-object"),
            (None, b"{nope", "payload-not-json"),
            (None, b"", "payload-not-json"),
            (None, b'{"size": "standard", "size": "large"}', "payload-not-json"),
            (None, b"[" * 60000, "payload-not-json"),
            (None, b" " * (entry.MAX_PAYLOAD + 1), "payload-too-large"),
        ]
        for payload, raw, reason in cases:
            with self.subTest(reason=reason, raw=(raw or b"")[:8]):
                self.assert_refused(self.host.request(f"stack {SLUG}", payload, raw), reason)
                self.assert_nothing_written()

    def test_a_judge_that_is_missing_or_not_roots_stops_the_request(self) -> None:
        # Guard: load_judge. The judge is code that runs as root.
        judge = self.host.root / "judge.py"
        judge.write_text(JUDGE.read_text())
        self.use_judge(judge)
        for mode in (0o666, 0o664, 0o646):
            judge.chmod(mode)
            self.assert_refused(self.host.stack(), "judge-unsafe")
        judge.unlink()
        judge.symlink_to(JUDGE)
        self.assert_refused(self.host.stack(), "judge-unsafe")
        judge.unlink()
        code, out, err = self.host.stack()
        self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: judge-missing\n"))
        judge.write_text("raise RuntimeError('EXAMPLE')\n")
        judge.chmod(0o644)
        code, out, err = self.host.stack()
        self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: judge-missing\n"))
        self.assert_nothing_written()

    def test_a_judge_that_cannot_read_yaml_fails_by_name(self) -> None:
        self.use_judge(self.fake_judge(raises="YamlMissingError"))
        code, out, err = self.host.stack()
        self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: judge-yaml-missing\n"))
        self.use_judge(self.fake_judge(raises="RuntimeError"))
        code, out, err = self.host.stack()
        self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: judge\n"))
        self.assert_nothing_written()

    def test_a_judge_message_that_repeats_a_secret_is_withheld(self) -> None:
        # Guard: the hidden values. The judge promises no value, and this is the second lock.
        self.use_judge(self.fake_judge(refusal=f"EXAMPLE rule about {CANARY}"))
        code, _out, err = self.host.stack()
        self.assertEqual(code, entry.EXIT_REFUSED)
        self.assertEqual(err, "refused: judge-refused\nwithheld: the message held a secret value\n")
        self.assertNotIn(CANARY, "".join(self.host.log))
        self.assert_nothing_written()

    def test_a_claim_the_judge_does_not_call_the_same_is_refused(self) -> None:
        self.use_judge(self.fake_judge(claim_state="unclaimed"))
        self.assert_refused(self.host.stack(), "claim-mismatch")
        self.assert_nothing_written()

    def test_the_secrets_values_reach_nothing_the_verb_prints_or_logs(self) -> None:
        code, out, err = self.host.stack()
        self.assertEqual(code, entry.EXIT_DONE, err)
        for text in (out, err, *self.host.log):
            self.assertNotIn(CANARY, text)
            self.assertNotIn(OWNER_EMAIL, text)
        for call in self.host.calls:
            self.assertNotIn(CANARY, " ".join(call.argv))


SITE_ADDRESS = SITE_URL
SCRIPT_ADDRESS = f"{SITE_ADDRESS}/bl-assets/admin-toolbar.min.js"


class FrozenSettingTests(EntryTestCase):
    """After the first stack, a restack changes only the restackable settings and `size`."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")
        self.env = environment_of(stack_parameters())
        self.env["adapters__sso__BreakGlassSSO__publicKey"] = KEY_A
        self.env["adapters__sso__BreakGlassSSO__supportIdentity"] = "EXAMPLE_IDENTITY_A"
        self.env["adapters__sso__BreakGlassSSO__tenant"] = "example-tenant"
        self.env["adminToolbar__url"] = SCRIPT_ADDRESS
        self.env["url"] = SITE_ADDRESS
        self.assertEqual(self.host.stack(**stack_parameters(environment=self.env))[0], 0)
        self.host.running.add(f"branchleft-compose@{SLUG}.service")
        self.compose = self.host.opt / SLUG / "compose.yml"

    def restack_with(
        self, environment: Mapping[str, object], **changes: object
    ) -> tuple[int, str, str]:
        return self.host.request(
            f"restack {SLUG}", stack_parameters(environment=dict(environment), **changes)
        )

    def installed_env(self) -> dict[str, object]:
        return dict(
            jmap(json.loads(self.compose.read_text()), "services", "ghost-a", "environment")
        )

    def test_a_site_address_change_is_refused_by_name(self) -> None:
        # Guard: the site address is frozen; a changed value is refused and never echoed.
        before = self.compose.read_bytes()
        env = {**self.env, "url": "https://elsewhere.example.invalid"}
        self.assertEqual(
            self.restack_with(env),
            (entry.EXIT_REFUSED, "", "refused: frozen-setting\nsettings: url\n"),
        )
        self.assertNotIn("elsewhere.example.invalid", self.restack_with(env)[2])
        self.assertEqual(self.compose.read_bytes(), before)

    def test_a_script_address_change_is_refused_by_name(self) -> None:
        # Guard: a remote script address is frozen like any other setting outside the short list.
        env = {**self.env, "adminToolbar__url": "https://elsewhere.example.invalid/x.js"}
        code, _out, err = self.restack_with(env)
        self.assertEqual(
            (code, err),
            (entry.EXIT_REFUSED, "refused: field-environment\nsettings: adminToolbar__url\n"),
        )
        self.assertNotIn("elsewhere.example.invalid", err)

    def test_a_break_glass_key_change_is_refused_naming_only_the_setting(self) -> None:
        before = self.compose.read_bytes()
        env = {**self.env, "adapters__sso__BreakGlassSSO__publicKey": KEY_B}
        code, out, err = self.restack_with(env)
        self.assertEqual(
            (code, out, err),
            (
                entry.EXIT_REFUSED,
                "",
                "refused: frozen-setting\nsettings: adapters__sso__BreakGlassSSO__publicKey\n",
            ),
        )
        self.assertNotIn(KEY_B, err)
        self.assertNotIn(KEY_A, err)
        self.assertEqual(self.compose.read_bytes(), before)

    def test_a_support_identity_change_is_refused_naming_only_the_setting(self) -> None:
        before = self.compose.read_bytes()
        env = {**self.env, "adapters__sso__BreakGlassSSO__supportIdentity": "EXAMPLE_IDENTITY_B"}
        code, out, err = self.restack_with(env)
        self.assertEqual(
            (code, out, err),
            (
                entry.EXIT_REFUSED,
                "",
                "refused: frozen-setting\n"
                "settings: adapters__sso__BreakGlassSSO__supportIdentity\n",
            ),
        )
        self.assertNotIn("EXAMPLE_IDENTITY_B", err)
        self.assertNotIn("EXAMPLE_IDENTITY_A", err)
        self.assertEqual(self.compose.read_bytes(), before)

    def test_a_tenant_name_change_is_refused_naming_only_the_setting(self) -> None:
        before = self.compose.read_bytes()
        env = {**self.env, "adapters__sso__BreakGlassSSO__tenant": "EXAMPLE_TENANT_B"}
        code, out, err = self.restack_with(env)
        self.assertEqual(
            (code, out, err),
            (
                entry.EXIT_REFUSED,
                "",
                "refused: frozen-setting\nsettings: adapters__sso__BreakGlassSSO__tenant\n",
            ),
        )
        self.assertNotIn("EXAMPLE_TENANT_B", err)
        self.assertNotIn("example-tenant", err)
        self.assertEqual(self.compose.read_bytes(), before)

    def test_every_setting_outside_the_short_list_is_frozen(self) -> None:
        # Guard: each allowed name not on the short list. A changed or added value is refused by
        # name; an omitted one keeps its installed value, so a default that changes later cannot
        # break a restack.
        for name in sorted(entry.ENVIRONMENT_NAMES - entry.RESTACKABLE_SETTINGS):
            if name in self.env:
                with self.subTest(setting=name, change="changed"):
                    env = {**self.env, name: "EXAMPLE_CHANGED"}
                    code, _out, err = self.restack_with(env)
                    self.assertEqual(
                        (code, err),
                        (entry.EXIT_REFUSED, f"refused: frozen-setting\nsettings: {name}\n"),
                    )
                    self.assertNotIn("EXAMPLE_CHANGED", err)
                with self.subTest(setting=name, change="omitted"):
                    installed = self.installed_env()
                    env = {k: v for k, v in self.env.items() if k != name}
                    self.assertEqual(self.restack_with(env)[0], entry.EXIT_DONE)
                    self.assertEqual(self.installed_env()[name], installed[name])
            else:
                with self.subTest(setting=name, change="added"):
                    env = {**self.env, name: "EXAMPLE_ADDED"}
                    code, _out, err = self.restack_with(env)
                    self.assertEqual(
                        (code, err),
                        (entry.EXIT_REFUSED, f"refused: frozen-setting\nsettings: {name}\n"),
                    )
                    self.assertNotIn("EXAMPLE_ADDED", err)

    def test_an_unknown_new_setting_is_frozen_until_it_is_listed(self) -> None:
        # Guard: a name the allowed list gains in a later release is frozen by default.
        new_names = entry.ENVIRONMENT_NAMES | {"EXAMPLE_NEW_SETTING"}
        with mock.patch.object(entry, "ENVIRONMENT_NAMES", new_names):
            env = {**self.env, "EXAMPLE_NEW_SETTING": "EXAMPLE_VALUE"}
            code, _out, err = self.restack_with(env)
        self.assertEqual(
            (code, err),
            (entry.EXIT_REFUSED, "refused: frozen-setting\nsettings: EXAMPLE_NEW_SETTING\n"),
        )

    def test_the_short_list_is_exactly_the_restackable_settings(self) -> None:
        self.assertEqual(
            sorted(entry.RESTACKABLE_SETTINGS),
            [
                "adminToolbar__url",
                "announcementBar__url",
                "client_sentry__disabled",
                "comments__url",
                "hostSettings__limits__limitSocialWeb__disabled",
                "hostSettings__limits__members__max",
                "hostSettings__limits__staff__max",
                "hostSettings__settingsOverrides__codeinjection_foot",
                "hostSettings__settingsOverrides__codeinjection_head",
                "hostSettings__settingsOverrides__firstpromoter",
                "hostSettings__settingsOverrides__portal_signup_checkbox_required",
                "hostSettings__settingsOverrides__portal_signup_terms_html",
                "hostSettings__settingsOverrides__transistor",
                "portal__url",
                "signupForm__url",
                "sodoSearch__styles",
                "sodoSearch__url",
                "theme__uploadLimits__compressedBytes",
                "theme__uploadLimits__entryUncompressedBytes",
                "theme__uploadLimits__totalUncompressedBytes",
            ],
        )
        self.assertTrue(entry.RESTACKABLE_SETTINGS <= entry.ENVIRONMENT_NAMES)

    def test_a_restackable_setting_changes_and_size_still_does(self) -> None:
        env = {**self.env, "hostSettings__limits__members__max": "25"}
        self.assertEqual(self.restack_with(env, size="small")[0], entry.EXIT_DONE)
        self.assertEqual(self.installed_env()["hostSettings__limits__members__max"], "25")

    def test_the_federation_key_is_accepted_by_restack_and_its_sibling_is_refused(self) -> None:
        # Guard: the federation key is restackable, so a restack may add it; a sibling switch
        # that is not on the short list is still refused by name.
        key = "hostSettings__limits__limitSocialWeb__disabled"
        sibling = "hostSettings__limits__limitStripeConnect__disabled"
        code, _out, _err = self.restack_with({**self.env, key: True})
        self.assertEqual(code, entry.EXIT_DONE)
        self.assertEqual(self.installed_env()[key], "true")
        code, _out, err = self.restack_with({**self.env, key: True, sibling: True})
        self.assertEqual(
            (code, err),
            (entry.EXIT_REFUSED, f"refused: frozen-setting\nsettings: {sibling}\n"),
        )

    def test_equal_values_pass(self) -> None:
        self.assertEqual(self.restack_with(self.env)[0], entry.EXIT_DONE)

    def test_a_changed_mail_flag_is_refused_by_name(self) -> None:
        code, _out, err = self.host.request(
            f"restack {SLUG}", stack_parameters(environment=self.env, mail=False)
        )
        self.assertEqual(
            (code, err), (entry.EXIT_REFUSED, "refused: frozen-setting\nsettings: mail\n")
        )

    def test_a_refusal_writes_nothing_and_restarts_nothing(self) -> None:
        before = self.host.files()
        calls = len(self.host.calls)
        code, _out, _err = self.restack_with(
            {**self.env, "url": "https://elsewhere.example.invalid"}
        )
        self.assertEqual(code, entry.EXIT_REFUSED)
        self.assertEqual(self.host.files(), before)
        self.assertFalse(
            any(c.argv[:2] == ["/fake/systemctl", "try-restart"] for c in self.host.calls[calls:])
        )

    def test_a_compose_file_the_entry_point_did_not_write_stops_by_name(self) -> None:
        self.compose.write_text("[]\n", encoding="utf-8")
        code, _out, err = self.restack_with(self.env)
        self.assertEqual((code, err), (entry.EXIT_FAILED, "failed: stack-read\n"))


class RestackTests(EntryTestCase):
    """`restack` replaces an enabled tenant's compose file in place, judged, then restarts it."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        self.host.running.add(f"branchleft-compose@{SLUG}.service")
        self.compose = self.host.opt / SLUG / "compose.yml"
        self.unit = f"branchleft-compose@{SLUG}.service"

    def restack(self, **changes: object) -> tuple[int, str, str]:
        return self.host.request(f"restack {SLUG}", {**stack_parameters(), **changes})

    def document(self) -> object:
        loaded: object = json.loads(self.compose.read_text())
        return loaded

    def test_a_judged_file_replaces_the_old_one_and_the_running_colour_restarts(self) -> None:
        # Guard: the rename over the old file, then the restart of the unit that is running.
        before = self.compose.read_text()
        installed = jmap(self.document(), "services", "ghost-a", "environment")
        code, out, err = self.restack(environment={"hostSettings__limits__members__max": "25"})
        self.assertEqual(
            (code, out, err),
            (entry.EXIT_DONE, f"compose.yml replaced\n{DEFERRED}\n", ""),
        )
        self.assertNotEqual(self.compose.read_text(), before)
        environment = jmap(self.document(), "services", "ghost-a", "environment")
        # The frozen settings carry over unchanged; the one ordinary setting is the new value.
        self.assertEqual(
            environment,
            {**installed, "hostSettings__limits__members__max": "25"},
        )
        self.assertEqual(stat.S_IMODE(self.compose.stat().st_mode), 0o644)
        self.assertEqual([p.name for p in self.compose.parent.iterdir()], ["compose.yml"])
        self.assertEqual(self.host.restarted, [self.unit])
        self.assertEqual(self.host.log[-1], f"verb=restack slug={SLUG} result=done")

    def test_a_restack_never_adds_a_second_ghost(self) -> None:
        # Guard (Mode A): the file a restack writes is the stack verb's one-colour file.
        self.assertEqual(
            self.restack(environment={"hostSettings__limits__members__max": "25"})[0],
            entry.EXIT_DONE,
        )
        self.assertEqual(sorted(jmap(self.document(), "services")), ["ghost-a"])
        self.assertNotIn("ghost-b", self.compose.read_text())

    def test_a_judge_refusal_leaves_the_file_on_disk_and_restarts_nothing(self) -> None:
        # Guard: judge_stack runs before the rename. A secret the secrets file lacks is the
        # judge's refusal for this environment; the old file must survive it byte for byte.
        before = self.compose.read_bytes()
        code, out, err = self.restack(
            environment={
                "hostSettings__limits__members__max": {"secret": "GHOST_NOT_IN_THE_SECRETS_FILE"}
            }
        )
        self.assertEqual((code, out), (entry.EXIT_REFUSED, ""))
        self.assertTrue(err.startswith("refused: judge-refused\n"), err)
        self.assertIn("secrets file has no key GHOST_NOT_IN_THE_SECRETS_FILE", err)
        self.assertNotIn(CANARY, err)
        self.assertEqual(self.compose.read_bytes(), before)
        self.assertEqual(self.host.restarted, [])
        self.assertEqual([p.name for p in self.compose.parent.iterdir()], ["compose.yml"])

    def test_a_restack_of_the_same_parameters_restarts_again_and_changes_no_file(self) -> None:
        # Guard: a retry after a failed restart settles itself: the file is there, so it restarts.
        self.host.restart_returncode = 1
        self.assertEqual(self.restack()[0], entry.EXIT_FAILED)
        self.host.restart_returncode = 0
        before = self.host.files()
        inode = self.compose.stat().st_ino
        code, out, err = self.restack()
        self.assertEqual(
            (code, out, err),
            (entry.EXIT_DONE, f"compose.yml already in place\n{DEFERRED}\n", ""),
        )
        self.assertEqual(self.host.files(), before)
        self.assertEqual(self.compose.stat().st_ino, inode)
        self.assertEqual(self.host.restarted, [self.unit, self.unit])

    def test_a_restart_that_fails_is_a_failed_step_named_by_the_program(self) -> None:
        self.host.restart_returncode = 1
        code, out, err = self.restack()
        self.assertEqual((code, out), (entry.EXIT_FAILED, ""))
        self.assertTrue(err.startswith("failed: restart\n"), err)

    def test_a_unit_that_is_not_running_is_not_started(self) -> None:
        # Guard: the restart is `try-restart`, which acts only on a running unit. A plain `restart`
        # would start a stopped one; the fake records that as `started`, and a sabotage of the
        # program to `restart` turns this case red.
        self.host.running.discard(self.unit)
        code, out, err = self.restack(environment={"hostSettings__limits__members__max": "25"})
        self.assertEqual(code, entry.EXIT_DONE, err)
        self.assertIn("not restarted: not running", out)
        self.assertEqual(self.host.started, [])
        self.assertNotIn(self.unit, self.host.running)
        self.assertEqual(self.host.restarted, [])

    def test_a_unit_still_starting_is_deferred_not_a_failed_timeout(self) -> None:
        # Guard: --no-block returns at once, so a start that outlasts the step timeout is reported
        # as deferred, not as `failed: timeout`. Only a unit in a failed state fails the request.
        self.host.states[self.unit] = "activating"
        code, out, err = self.restack(environment={"hostSettings__limits__members__max": "25"})
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertIn(DEFERRED, out)
        self.assertEqual(self.host.started, [])

    def test_a_unit_that_fails_after_a_deferred_restack_is_reported_failed_by_a_later_status(
        self,
    ) -> None:
        # Guard: the restack reply is deferred while the unit starts, so the failure that comes
        # after it is never in that reply. A later `status` read must show the unit's own state.
        self.host.states[self.unit] = "activating"
        code, out, err = self.restack(environment={"hostSettings__limits__members__max": "25"})
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertIn(DEFERRED, out)
        self.host.states[self.unit] = "failed"
        code, out, err = self.host.request(f"status {SLUG}")
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertIn("unit=failed\n", out)

    def test_a_unit_in_a_failed_state_fails_the_restart_step(self) -> None:
        self.host.states[self.unit] = "failed"
        code, out, err = self.restack()
        self.assertEqual((code, out), (entry.EXIT_FAILED, ""))
        self.assertTrue(err.startswith("failed: restart\n"), err)

    def test_a_slug_never_claimed_here_is_refused(self) -> None:
        self.host.hand_made_tenant(OTHER)
        self.assert_refused(
            self.host.request(f"restack {OTHER}", stack_parameters()), "not-claimed-here"
        )

    def test_a_tenant_that_is_not_enabled_is_refused_and_nothing_restarts(self) -> None:
        # Guard: require_enabled. A stack that was never enabled must not be restarted into life.
        self.host.enabled.discard(self.unit)
        self.assert_refused(self.restack(), "enable-first")
        self.assertEqual(self.host.restarted, [])

    def test_a_tenant_without_a_stack_file_is_refused_stack_first(self) -> None:
        self.compose.unlink()
        self.assert_refused(self.restack(), "stack-first")

    def test_a_request_that_names_a_uid_a_port_or_a_pin_is_refused_by_name(self) -> None:
        # Guard: the claim is never changed by a request. Only the stack's own parameters pass.
        cases: dict[str, tuple[dict[str, object], str]] = {
            "uid": ({"uid": 30999}, "payload-keys"),
            "ports": ({"port_a": 40100}, "payload-keys"),
            "pin": ({"image_env_text": PIN}, "pin-not-accepted"),
            "compose": ({"compose_text": "{}"}, "compose-not-accepted"),
        }
        for case, (extra, reason) in cases.items():
            with self.subTest(case=case):
                code, out, err = self.restack(**extra)
                self.assertEqual((code, out), (entry.EXIT_REFUSED, ""))
                self.assertEqual(err, f"refused: {reason}\n")
        self.assertEqual(self.host.restarted, [])

    def test_the_request_that_changes_nothing_but_the_claim_is_not_a_stack_change(self) -> None:
        # The claim's uid and ports come from the marker: the file gets them, whatever the request.
        self.assertEqual(self.restack(size="small")[0], entry.EXIT_DONE)
        document = self.document()
        self.assertEqual(jget(document, "services", "ghost-a", "user"), "30000:30000")
        self.assertEqual(jget(document, "services", "ghost-a", "ports"), [f"{BIND}:40000:2368"])


class MailReleaseTests(EntryTestCase):
    """`mail__transport` moves from stub to SMTP once, and only after the slug's import passed."""

    REFUSED_TRANSPORT = "refused: frozen-setting\nsettings: mail__transport\n"

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")
        self.env = {**environment_of(stack_parameters()), "mail__transport": "stub"}
        self.assertEqual(self.host.stack(**stack_parameters(environment=self.env))[0], 0)
        self.host.running.add(f"branchleft-compose@{SLUG}.service")
        self.compose = self.host.opt / SLUG / "compose.yml"
        self.unit = f"branchleft-compose@{SLUG}.service"
        self.record_file = self.host.awaiting_dir / f"{SLUG}.json"

    def write_record(self, state: str) -> None:
        self.record_file.write_text(
            json.dumps({"slug": SLUG, "promotion": PROMOTION, "state": state, "report": []}) + "\n",
            encoding="utf-8",
        )
        os.chmod(self.record_file, 0o600)

    def smtp_env(self) -> dict[str, object]:
        return {**self.env, "mail__transport": "SMTP"}

    def restack_with(
        self, environment: Mapping[str, object], **changes: object
    ) -> tuple[int, str, str]:
        return self.host.request(
            f"restack {SLUG}", stack_parameters(environment=dict(environment), **changes)
        )

    def document(self) -> object:
        loaded: object = json.loads(self.compose.read_text())
        return loaded

    def test_a_passed_record_releases_stub_to_smtp_and_changes_that_setting_only(self) -> None:
        # Guard: the one exception. The file changes in mail__transport and nothing else, and the
        # running colour is restarted so it reads the new value.
        self.write_record("passed")
        before = self.document()
        code, out, err = self.restack_with(self.smtp_env())
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertTrue(out.startswith("compose.yml replaced\n"), out)
        expected = json.loads(json.dumps(before))
        jmap(expected, "services", "ghost-a", "environment")["mail__transport"] = "SMTP"
        self.assertEqual(self.document(), expected)
        self.assertEqual(self.host.restarted, [self.unit])

    def test_the_same_release_again_passes_and_restarts_again(self) -> None:
        # Guard: a retry works. With SMTP installed, asking for SMTP is an equal value.
        self.write_record("passed")
        self.assertEqual(self.restack_with(self.smtp_env())[0], entry.EXIT_DONE)
        before = self.compose.read_bytes()
        code, out, err = self.restack_with(self.smtp_env())
        self.assertEqual(
            (code, out, err),
            (entry.EXIT_DONE, f"compose.yml already in place\n{DEFERRED}\n", ""),
        )
        self.assertEqual(self.compose.read_bytes(), before)
        self.assertEqual(self.host.restarted, [self.unit, self.unit])

    def test_an_awaiting_record_or_no_record_refuses_the_release_by_name(self) -> None:
        # Guard: only a `passed` record releases. Both an `awaiting` record and no record refuse.
        before = self.compose.read_bytes()
        for record in ("awaiting", None):
            with self.subTest(record=record):
                if record is None:
                    self.record_file.unlink(missing_ok=True)
                else:
                    self.write_record(record)
                code, out, err = self.restack_with(self.smtp_env())
                self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", self.REFUSED_TRANSPORT))
                self.assertEqual(self.compose.read_bytes(), before)
                self.assertEqual(self.host.restarted, [])

    def test_a_reverse_change_from_smtp_to_stub_is_refused_even_with_a_passed_record(self) -> None:
        # Guard: the exception runs one way only. Once SMTP is installed, stub is refused.
        self.write_record("passed")
        self.assertEqual(self.restack_with(self.smtp_env())[0], entry.EXIT_DONE)
        before = self.compose.read_bytes()
        restarts = list(self.host.restarted)
        code, out, err = self.restack_with(self.env)
        self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", self.REFUSED_TRANSPORT))
        self.assertEqual(self.compose.read_bytes(), before)
        self.assertEqual(self.host.restarted, restarts)

    def test_other_transport_values_are_refused_by_name(self) -> None:
        # Guard: the exception allows exactly `stub` to exactly `SMTP`. A different value, a
        # change of letter case, or an empty value are each refused as the setting.
        self.write_record("passed")
        before = self.compose.read_bytes()
        for value in ("smtp", "sendmail", ""):
            with self.subTest(value=value):
                code, out, err = self.restack_with({**self.env, "mail__transport": value})
                self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", self.REFUSED_TRANSPORT))
                self.assertEqual(self.compose.read_bytes(), before)
        self.assertEqual(self.host.restarted, [])

    def test_a_transport_added_where_none_is_installed_is_refused(self) -> None:
        # Guard: the release is a change of an installed `stub`, never an addition.
        self.compose.unlink()
        self.assertEqual(self.host.stack(**stack_parameters())[0], entry.EXIT_DONE)
        self.write_record("passed")
        before = self.compose.read_bytes()
        code, out, err = self.restack_with(self.smtp_env())
        self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", self.REFUSED_TRANSPORT))
        self.assertEqual(self.compose.read_bytes(), before)
        self.assertEqual(self.host.restarted, [])

    def test_a_passed_record_with_a_reset_under_way_does_not_release_mail(self) -> None:
        # Guard: an interrupted reset keeps the record `passed`, so the release also reads
        # `resetting`. A half-emptied site must not have its mail switched to SMTP.
        self.write_record("passed")
        record = json.loads(self.record_file.read_text())
        record["resetting"] = "approval-1"
        self.record_file.write_text(json.dumps(record))
        before = self.compose.read_bytes()
        code, out, err = self.restack_with(self.smtp_env())
        self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", self.REFUSED_TRANSPORT))
        self.assertEqual(self.compose.read_bytes(), before)

    def test_the_release_with_another_frozen_change_is_refused_naming_only_the_other(self) -> None:
        # Guard: the exception skips only mail__transport. Another frozen setting in the same
        # request is still refused by name, and nothing changes. (`mail__options__port` stands in
        # for the other frozen setting; the fixture has no spool setting.)
        self.write_record("passed")
        before = self.compose.read_bytes()
        env = {**self.smtp_env(), "mail__options__port": 2525}
        code, out, err = self.restack_with(env)
        self.assertEqual(
            (code, out, err),
            (entry.EXIT_REFUSED, "", "refused: frozen-setting\nsettings: mail__options__port\n"),
        )
        self.assertEqual(self.compose.read_bytes(), before)
        self.assertEqual(self.host.restarted, [])

    def test_an_unreadable_record_refuses_the_release_but_an_ordinary_restack_still_works(
        self,
    ) -> None:
        # Guard: the record is read only for the release, so a bad record blocks that change alone.
        self.record_file.write_text("not json\n", encoding="utf-8")
        os.chmod(self.record_file, 0o600)
        self.assert_refused(self.restack_with(self.smtp_env()), "record-unreadable")
        code, _out, err = self.restack_with(
            {**self.env, "hostSettings__limits__members__max": "25"}
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))


class StatusTests(EntryTestCase):
    def test_status_says_only_that_for_a_slug_this_entry_point_never_claimed(self) -> None:
        self.host.hand_made_tenant()
        code, out, _err = self.host.request(f"status {OTHER}")
        self.assertEqual(
            (code, out), (entry.EXIT_DONE, "claimed-here=no\nhealth=unknown\nrunning=unknown\n")
        )

    def test_status_follows_a_slug_through_the_steps(self) -> None:
        self.host.claim()
        self.host.containers = ""
        self.assertEqual(
            self.host.request(f"status {SLUG}")[1],
            "claimed-here=yes\nuid=30000\nport_a=40000\nport_b=40001\nport_health=40002\n"
            "port_front=40003\n"
            "volumes=yes\nsecrets=no\nstack=no\nenabled=no\nslot=no\nunit=inactive\n"
            "health=unknown\nrunning=unknown\n",
        )
        self.host.get_to("key")
        self.assertEqual(
            self.host.request(f"status {SLUG}")[1],
            "claimed-here=yes\nuid=30000\nport_a=40000\nport_b=40001\nport_health=40002\n"
            "port_front=40003\n"
            "volumes=yes\nsecrets=yes\nstack=no\nenabled=yes\nslot=yes\nunit=inactive\n"
            "health=unknown\nrunning=unknown\n",
        )

    def health_and_running(self) -> str:
        """The last two lines of a claimed slug's status, read after the host's fake is set."""
        lines = self.host.request(f"status {SLUG}")[1].splitlines()
        self.assertEqual(sum(line.startswith("health=") for line in lines), 1)
        return lines[-2] + " " + lines[-1]

    def test_status_reports_health_and_digest_of_the_one_running_ghost(self) -> None:
        # Guard: a caller reads the host's own word on health, and the digest the site runs.
        self.host.claim()
        self.host.health = "healthy"
        self.assertEqual(self.health_and_running(), f"health=healthy running={IMAGE_DIGEST}")
        self.host.health = "unhealthy"
        self.assertEqual(self.health_and_running(), f"health=unhealthy running={IMAGE_DIGEST}")

    def test_status_says_unknown_for_a_starting_container_no_container_or_two(self) -> None:
        self.host.claim()
        self.host.health = "starting"
        self.assertEqual(self.health_and_running(), "health=unknown running=" + IMAGE_DIGEST)
        self.host.health = "healthy"
        self.host.containers = ""
        self.assertEqual(self.health_and_running(), "health=unknown running=unknown")
        self.host.containers = CONTAINER_ID + "\n" + "b" * 64
        self.assertEqual(self.health_and_running(), "health=unknown running=unknown")

    def test_status_says_unknown_when_the_running_container_is_not_a_ghost(self) -> None:
        self.host.claim()
        self.host.service = "db"
        self.assertEqual(self.health_and_running(), "health=unknown running=unknown")


IMAGE_REF = f"ghcr.io/branchleft/ghost-tenant@{IMAGE_DIGEST}"


class ImageTests(EntryTestCase):
    """`prefetch` pulls one digest and nothing else; `status` adds one presence line on request."""

    def prefetch(self, text: bytes) -> tuple[int, str, str]:
        return self.host.request(f"prefetch {SLUG}", raw=text)

    def test_prefetch_pulls_the_digest_with_the_registry_key_and_prints_one_code(self) -> None:
        code, out, err = self.prefetch((IMAGE_REF + "\n").encode())
        self.assertEqual((code, out, err), (entry.EXIT_DONE, "prefetch=done\n", ""))
        self.assertEqual(len(self.host.calls), 1)
        self.assertEqual(
            self.host.calls[0].argv,
            [
                "/fake/env",
                "DOCKER_CONFIG=/etc/branchleft/registry/docker",
                "/fake/docker",
                "pull",
                "--quiet",
                IMAGE_REF,
            ],
        )
        self.assertIsNone(self.host.calls[0].stdin)

    def test_prefetch_accepts_the_line_without_its_newline(self) -> None:
        self.assertEqual(self.prefetch(IMAGE_REF.encode())[0], entry.EXIT_DONE)

    def test_prefetch_refuses_anything_but_one_digest_before_any_program_runs(self) -> None:
        # Guard: the shape check. Each case is a near miss: a tag, another repository, a digest
        # of the wrong length or case, extra text, a second line, a carriage return, or no line.
        digest = IMAGE_DIGEST
        cases = {
            "tag": b"ghcr.io/branchleft/ghost-tenant:latest\n",
            "tag-and-digest": (IMAGE_REF + "x").encode(),
            "other-repository": f"ghcr.io/branchleft/other@{digest}\n".encode(),
            "other-registry": f"docker.io/branchleft/ghost-tenant@{digest}\n".encode(),
            "short-digest": f"ghcr.io/branchleft/ghost-tenant@sha256:{'b' * 63}\n".encode(),
            "long-digest": f"ghcr.io/branchleft/ghost-tenant@sha256:{'b' * 65}\n".encode(),
            "upper-case-digest": f"ghcr.io/branchleft/ghost-tenant@sha256:{'B' * 64}\n".encode(),
            "second-line": (IMAGE_REF + "\n" + IMAGE_REF + "\n").encode(),
            "carriage-return": (IMAGE_REF + "\r\n").encode(),
            "blank-line": (IMAGE_REF + "\n\n").encode(),
            "empty": b"\n",
            "not-utf8": b"\xff\xfe",
            "too-long": b"a" * (entry.IMAGE_LINE_LIMIT + 1),
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                self.assert_refused(self.prefetch(text), "image-reference")
                self.assertEqual(self.host.calls, [])

    def test_prefetch_with_no_reference_on_stdin_is_refused(self) -> None:
        self.assert_refused(self.prefetch(b""), "image-reference")
        self.assertEqual(self.host.calls, [])

    def test_a_refused_reference_is_never_echoed(self) -> None:
        code, out, err = self.prefetch(b"ghcr.io/branchleft/ghost-tenant:EXAMPLE_TAG\n")
        self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", "refused: image-reference\n"))

    def test_a_failed_pull_is_a_failed_step_with_its_own_message(self) -> None:
        self.host.pull_returncode = 1
        code, out, err = self.prefetch((IMAGE_REF + "\n").encode())
        self.assertEqual(code, entry.EXIT_FAILED)
        self.assertEqual(out, "")
        self.assertEqual(err, "failed: pull\nEXAMPLE pull refusal\n")

    def test_prefetch_has_its_own_longer_limit_and_every_other_call_keeps_the_step_limit(
        self,
    ) -> None:
        # Guard: a 341 MiB first pull at 20 Mbit/s is about 143 s; the limit for it must be longer
        # than that and no longer than the controller's transport cap (600 s). Other verbs keep 120.
        self.assertEqual(entry.STEP_TIMEOUT_SECONDS, 120)
        self.assertGreater(entry.PREFETCH_TIMEOUT_SECONDS, 3 * 143)
        self.assertLessEqual(entry.PREFETCH_TIMEOUT_SECONDS, 600)
        self.assertEqual(self.prefetch((IMAGE_REF + "\n").encode())[0], entry.EXIT_DONE)
        self.assertEqual(self.host.calls[0].timeout, entry.PREFETCH_TIMEOUT_SECONDS)
        self.host.images.add(IMAGE_REF)
        self.host.request(f"status {SLUG}", raw=(IMAGE_REF + "\n").encode())
        self.assertTrue(
            all(call.timeout == entry.STEP_TIMEOUT_SECONDS for call in self.host.calls[1:])
        )

    def test_a_pull_stopped_by_its_limit_is_run_again_and_then_completes(self) -> None:
        # Guard: a stopped pull is a failed step that leaves no marker or file behind, and the
        # same request run again succeeds (docker keeps the layers it already finished).
        before = self.host.files()
        self.host.pull_stopped = True
        code, out, err = self.prefetch((IMAGE_REF + "\n").encode())
        self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: timeout\n"))
        self.assertEqual(self.host.files(), before)
        self.host.pull_stopped = False
        self.assertEqual(
            self.prefetch((IMAGE_REF + "\n").encode()), (entry.EXIT_DONE, "prefetch=done\n", "")
        )
        self.assertIn(IMAGE_REF, self.host.images)

    def test_prefetch_changes_no_slug_state_and_writes_no_file(self) -> None:
        # Guard: prefetch is host-wide and touches nothing a site runs from.
        before = self.host.files()
        self.assertEqual(self.prefetch((IMAGE_REF + "\n").encode())[0], entry.EXIT_DONE)
        self.assertEqual(self.host.files(), before)
        self.assertEqual({call.argv[0] for call in self.host.calls}, {"/fake/env"})

    def test_status_without_stdin_adds_only_the_health_and_running_lines(self) -> None:
        self.host.claim()
        before = len(self.host.calls)
        code, out, _err = self.host.request(f"status {SLUG}")
        self.assertEqual(code, entry.EXIT_DONE)
        self.assertNotIn("image=", out)
        self.assertTrue(out.endswith(f"health=healthy\nrunning={IMAGE_DIGEST}\n"), out)
        self.assertFalse(any("image" in call.argv for call in self.host.calls[before:]))

    def test_status_with_a_reference_adds_one_presence_line_from_the_local_store(self) -> None:
        self.host.claim()
        plain = self.host.request(f"status {SLUG}")[1]
        self.host.images.add(IMAGE_REF)
        code, out, _err = self.host.request(f"status {SLUG}", raw=(IMAGE_REF + "\n").encode())
        self.assertEqual((code, out), (entry.EXIT_DONE, plain + "image=yes\n"))
        self.assertEqual(
            self.host.calls[-1].argv,
            ["/fake/docker", "image", "inspect", "--format={{.Id}}", IMAGE_REF],
        )
        self.assertIsNone(self.host.calls[-1].stdin)
        self.assertFalse(any("pull" in call.argv for call in self.host.calls))

    def test_status_reports_an_absent_image_as_no(self) -> None:
        code, out, _err = self.host.request(f"status {OTHER}", raw=(IMAGE_REF + "\n").encode())
        self.assertEqual(
            (code, out),
            (entry.EXIT_DONE, "claimed-here=no\nhealth=unknown\nrunning=unknown\nimage=no\n"),
        )

    def test_status_refuses_a_bad_reference_on_stdin_by_name(self) -> None:
        self.assert_refused(
            self.host.request(f"status {SLUG}", raw=b"ghcr.io/branchleft/ghost-tenant:latest\n"),
            "image-reference",
        )
        self.assertEqual(self.host.calls, [])


class RegisterTests(EntryTestCase):
    def test_a_register_directory_that_is_not_closed_stops_every_verb(self) -> None:
        for mode in (0o755, 0o770, 0o500):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.host.entry, mode)
                for verb in ("status", "claim", "secrets", "enable", "key", "owner"):
                    self.assert_refused(self.host.request(f"{verb} {SLUG}"), "register-unsafe")
        os.chmod(self.host.entry, 0o700)
        self.assertEqual(self.host.calls, [])

    def test_a_register_directory_that_is_a_link_or_absent_is_refused(self) -> None:
        elsewhere = self.host.root / "elsewhere"
        elsewhere.mkdir()
        os.chmod(elsewhere, 0o700)
        shutil.rmtree(self.host.entry)
        self.assert_refused(self.host.request(f"status {SLUG}"), "register-unsafe")
        self.host.entry.symlink_to(elsewhere)
        self.assert_refused(self.host.request(f"status {SLUG}"), "register-unsafe")

    def test_a_marker_that_is_loose_a_link_or_unreadable_stops_the_request(self) -> None:
        self.host.claim()
        marker = self.host.entry / f"{SLUG}.json"
        os.chmod(marker, 0o644)
        self.assert_refused(self.host.request(f"enable {SLUG}"), "register-unsafe")
        os.chmod(marker, 0o600)
        marker.write_text("not json")
        self.assert_refused(self.host.request(f"enable {SLUG}"), "register-unsafe")
        marker.write_text('{"uid": "x", "port": 1}')
        self.assert_refused(self.host.request(f"enable {SLUG}"), "register-unsafe")
        marker.write_text("[]")
        self.assert_refused(self.host.request(f"enable {SLUG}"), "register-unsafe")
        marker.unlink()
        target = self.host.root / "target"
        target.write_text('{"uid": 30000, "port": 40000}')
        os.chmod(target, 0o600)
        marker.symlink_to(target)
        self.assert_refused(self.host.request(f"enable {SLUG}"), "register-unsafe")

    def test_an_unreadable_marker_of_another_slug_stops_a_claim(self) -> None:
        (self.host.entry / f"{OTHER}.json").write_text("{}")
        os.chmod(self.host.entry / f"{OTHER}.json", 0o644)
        self.assert_refused(self.host.request(f"claim {SLUG}"), "register-unsafe")

    def test_a_request_while_another_runs_is_busy_and_changes_nothing(self) -> None:
        fd = os.open(self.host.entry / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        code, out, err = self.host.request(f"claim {SLUG}")
        self.assertEqual((code, out, err), (entry.EXIT_BUSY, "", "busy\n"))
        self.assertEqual(self.host.calls, [])


class LogTests(EntryTestCase):
    def test_every_request_leaves_one_log_line_with_no_payload(self) -> None:
        self.host.claim()
        self.host.request(f"secrets {SLUG}", {"template": TEMPLATE, "values": VALUES})
        self.host.request("bash -c id")
        self.host.request(f"enable {OTHER}")
        self.assertEqual(
            self.host.log[0:1] + self.host.log[-2:],
            [
                f"verb=claim slug={SLUG} result=done",
                "verb=- slug=- result=refused reason=request-shape",
                f"verb=enable slug={OTHER} result=refused reason=not-claimed-here",
            ],
        )
        for line in self.host.log:
            self.assertNotIn(CANARY, line)


class RealRunnerTests(unittest.TestCase):
    """The real runner, against small programs on disk: a clean environment, stdin, no shell."""

    def test_a_limit_passed_to_the_runner_ends_a_slow_child_as_a_timeout(self) -> None:
        # Guard: the per-call limit is the one the runner enforces, so `prefetch` gets its own.
        with self.assertRaises(entry.FailedError) as caught:
            entry.run_command(
                [sys.executable, "-c", "import time; time.sleep(5)"], None, timeout=0.2
            )
        self.assertEqual(caught.exception.step, "timeout")

    def test_the_child_gets_the_given_stdin_and_a_clean_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "child.py"
            script.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "print(sorted(os.environ))\n"
                "print(sys.stdin.read())\n"
                "sys.exit(3)\n",
                encoding="utf-8",
            )
            os.chmod(script, 0o700)
            os.environ["SSH_ORIGINAL_COMMAND"] = "EXAMPLE"
            self.addCleanup(os.environ.pop, "SSH_ORIGINAL_COMMAND", None)
            outcome = entry.run_command([str(script)], b"EXAMPLE_STDIN")
            self.assertEqual(outcome.returncode, 3)
            self.assertEqual(outcome.stdout.splitlines()[1], "EXAMPLE_STDIN")
            self.assertNotIn("SSH_ORIGINAL_COMMAND", outcome.stdout.splitlines()[0])
            self.assertIn("PATH", outcome.stdout.splitlines()[0])
            empty = entry.run_command([str(script)], None)
            self.assertEqual(empty.stdout.splitlines()[1], "")

    def test_a_missing_program_fails_closed_by_name(self) -> None:
        with self.assertRaises(entry.FailedError) as caught:
            entry.run_command(["/nonexistent/example"], None)
        self.assertEqual(caught.exception.step, "program-missing")


class PlatformContractTests(EntryTestCase):
    """`stack` builds from what the platform's renderer produces, and cannot drift from it.

    The role may not import render-core (ANS-12), so its contract file is vendored beside these
    tests, byte for byte, and the program's own copies are held equal to it here. A change to
    either side that the other lacks fails these tests.
    """

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("secrets")
        self.compose = self.host.opt / SLUG / "compose.yml"

    def document(self) -> object:
        loaded: object = json.loads(self.compose.read_text())
        return loaded

    def assert_nothing_written(self) -> None:
        self.assertFalse((self.host.opt / SLUG).exists())

    def test_the_names_a_stack_accepts_are_the_names_the_platform_produces(self) -> None:
        # Guard: ENVIRONMENT_NAMES, in both directions: a name added or dropped on one side fails.
        self.assertEqual(sorted(entry.ENVIRONMENT_NAMES), contract_names())
        self.assertEqual(contract_names(), sorted(set(contract_names())))

    def test_every_name_the_platform_produces_is_accepted_and_written(self) -> None:
        # A maximal request: every name the platform produces at once, which the cap must admit.
        names = contract_names()
        self.assertEqual(len(names), entry.MAX_ENVIRONMENT)
        values: dict[str, object] = {name: "v" for name in names}
        # The script settings take their only allowed values: empty code injection and the site's
        # own widget addresses. Every other name takes the placeholder.
        values["url"] = SITE_ADDRESS
        values.update({name: "" for name in CODE_INJECTION})
        values.update(WIDGET_ADDRESSES)
        values.update(
            {
                "client_sentry__disabled": True,
                "hostSettings__settingsOverrides__firstpromoter": False,
                "hostSettings__settingsOverrides__transistor": False,
            }
        )
        self.assertEqual(
            self.host.stack(**stack_parameters(mail=False, environment=values))[0], entry.EXIT_DONE
        )
        written = jmap(self.document(), "services", "ghost-a", "environment")
        self.assertEqual(sorted(written), sorted(values))

    def test_a_name_the_renderer_added_is_accepted_and_written_as_its_value(self) -> None:
        # sendWelcomeEmail is in the contract; a false value reaches the compose text as "false".
        self.assertIn("sendWelcomeEmail", contract_names())
        environment = {"url": SITE_URL, "sendWelcomeEmail": False}
        self.assertEqual(
            self.host.stack(**stack_parameters(mail=False, environment=environment))[0],
            entry.EXIT_DONE,
        )
        self.assertEqual(
            jget(self.document(), "services", "ghost-a", "environment", "sendWelcomeEmail"),
            "false",
        )

    def test_a_name_the_platform_never_produces_is_refused_and_nothing_is_written(self) -> None:
        # Guard: the membership check. Each name is well formed, so only the set refuses it.
        for name in ("NODE_OPTIONS", "LD_PRELOAD", "url2", "Url", "database__connection__host2"):
            with self.subTest(name=name):
                self.assertIsNotNone(entry.ENV_KEY_PATTERN.match(name))
                self.assertNotIn(name, contract_names())
                environment = {"url": SITE_URL, name: "v"}
                self.assert_refused(
                    self.host.stack(**stack_parameters(mail=False, environment=environment)),
                    "field-environment",
                )
                self.assert_nothing_written()

    def test_a_refused_name_is_never_repeated_in_the_refusal(self) -> None:
        code, out, err = self.host.stack(**stack_parameters(environment={"NODE_OPTIONS": "v"}))
        self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", "refused: field-environment\n"))

    def test_the_size_caps_are_the_caps_the_platform_states(self) -> None:
        # Guard: SIZES, in both directions: the same tiers, and in each the same four numbers.
        caps = contract_caps()
        self.assertEqual(sorted(entry.SIZES), sorted(caps))
        for tier, mine in entry.SIZES.items():
            with self.subTest(tier=tier):
                theirs = caps[tier]
                self.assertEqual(
                    {
                        "cpus": mine.cpus,
                        "cpuShares": mine.cpu_shares,
                        "pidsLimit": mine.pids_limit,
                        "nofile": mine.nofile,
                    },
                    theirs,
                )

    def test_the_stack_written_for_a_size_carries_that_sizes_platform_caps(self) -> None:
        caps = contract_caps()
        self.assertEqual(self.host.stack(**stack_parameters(size="large"))[0], entry.EXIT_DONE)
        service = jmap(self.document(), "services", "ghost-a")
        theirs = caps["large"]
        self.assertEqual(service["cpus"], theirs["cpus"])
        self.assertEqual(service["cpu_shares"], theirs["cpuShares"])
        self.assertEqual(service["pids_limit"], theirs["pidsLimit"])
        self.assertEqual(
            service["ulimits"], {"nofile": {"soft": theirs["nofile"], "hard": theirs["nofile"]}}
        )


class EntryContractTests(EntryTestCase):
    """The verbs, exit codes and status keys the platform's contract names are the program's own.

    The contract file is vendored beside these tests, so a verb, code or key renamed on either
    side fails here.
    """

    def test_every_verb_the_contract_names_is_one_the_program_accepts(self) -> None:
        # Guard: the program may accept more verbs than the contract names, never fewer.
        self.assertLessEqual(set(contract_strings("entryVerbs")), set(entry.VERBS))

    def test_the_exit_codes_are_exactly_the_five_the_contract_names(self) -> None:
        # Guard: both directions, each word at the program's own constant.
        self.assertEqual(
            contract_exit_codes(),
            {
                "done": entry.EXIT_DONE,
                "refused": entry.EXIT_REFUSED,
                "usage": entry.EXIT_USAGE,
                "busy": entry.EXIT_BUSY,
                "failed": entry.EXIT_FAILED,
            },
        )

    def test_a_claimed_slug_prints_every_status_key_the_contract_names(self) -> None:
        # The whole status step, as the program prints it for a claimed slug.
        self.host.claim()
        code, out, _err = self.host.request(f"status {SLUG}")
        self.assertEqual(code, entry.EXIT_DONE)
        printed = {line.split("=", 1)[0] for line in out.splitlines()}
        self.assertLessEqual(set(contract_strings("entryStatusKeys")), printed)


class RoleContractTests(unittest.TestCase):
    """The program's constants are held equal to the role's variables and to the other roles'."""

    @staticmethod
    def variables(role: str) -> dict[str, object]:
        loaded: dict[str, object] = YAML(typ="safe").load(
            (ROLES / role / "vars" / "main.yml").read_text(encoding="utf-8")
        )
        return loaded

    def test_the_serve_flag_is_the_one_the_role_grants_and_forces(self) -> None:
        own = self.variables("tenant_entry")
        self.assertEqual(own["tenant_entry_serve_flag"], entry.SERVE_FLAG)
        self.assertEqual(own["tenant_entry_program"], "/usr/local/sbin/branchleft-tenant-entry")

    def test_the_default_paths_are_the_ones_other_roles_install_at(self) -> None:
        paths = entry.Paths()
        own = self.variables("tenant_entry")
        self.assertEqual(paths.import_dir, own["tenant_entry_import_dir"])
        self.assertEqual(paths.age, own["tenant_entry_age"])
        self.assertEqual(paths.age_keygen, own["tenant_entry_age_keygen"])
        self.assertEqual(paths.awaiting_dir, own["tenant_entry_awaiting_dir"])
        self.assertEqual(paths.secrets_program, own["tenant_entry_secrets_program"])
        self.assertEqual(paths.entry_dir, own["tenant_entry_register_dir"])
        onboarding = self.variables("tenant_onboarding")
        program_dir = onboarding["tenant_onboarding_program_dir"]
        self.assertEqual(os.path.dirname(paths.secrets_program), program_dir)
        self.assertEqual(os.path.dirname(paths.volume_program), program_dir)
        self.assertEqual(
            onboarding["tenant_onboarding_program"],
            "{{ tenant_onboarding_program_dir }}/provision_tenant_volume.py",
        )
        self.assertEqual(os.path.basename(paths.volume_program), "provision_tenant_volume.py")
        slots = self.variables("deploy_slot_keys")
        self.assertEqual(paths.slot_program, slots["deploy_slot_keys_program_path"])

    def test_the_judge_is_a_byte_identical_copy_of_the_one_tenant_compose_runs(self) -> None:
        # ANS-12: no role imports another, so the copy is held to its original here.
        original = ROLES / "tenant_compose" / "library" / "tenant_compose_check.py"
        self.assertEqual(JUDGE.read_bytes(), original.read_bytes())

    def test_the_judge_path_and_the_python_are_the_ones_the_role_installs(self) -> None:
        own = self.variables("tenant_entry")
        self.assertEqual(
            own["tenant_entry_judge"], "{{ tenant_entry_judge_dir }}/tenant_compose_check.py"
        )
        self.assertEqual(
            os.path.join(str(own["tenant_entry_judge_dir"]), "tenant_compose_check.py"),
            entry.Paths().judge_module,
        )
        program = (ROLE / "files" / "branchleft_tenant_entry.py").read_text(encoding="utf-8")
        self.assertEqual(program.splitlines()[0], f"#!{own['tenant_entry_python']} -I")

    def test_the_owner_script_and_node_are_where_the_role_installs_them(self) -> None:
        own = self.variables("tenant_entry")
        paths = entry.Paths()
        self.assertEqual(own["tenant_entry_owner_program"], paths.owner_program)
        self.assertEqual(
            os.path.dirname(paths.owner_program),
            self.variables("tenant_onboarding")["tenant_onboarding_program_dir"],
        )
        self.assertEqual(own["tenant_entry_node"], "{{ tenant_entry_node_dir }}/bin/node")
        self.assertEqual(own["tenant_entry_node_dir"], "{{ tenant_entry_judge_dir }}/node")
        self.assertEqual(
            os.path.join(str(own["tenant_entry_judge_dir"]), "node", "bin", "node"), paths.node
        )

    def test_the_owner_script_is_pinned_to_a_commit_and_a_digest(self) -> None:
        own = self.variables("tenant_entry")
        self.assertRegex(str(own["tenant_entry_owner_ghost_commit"]), r"\A[0-9a-f]{40}\Z")
        self.assertRegex(str(own["tenant_entry_owner_program_sha256"]), r"\A[0-9a-f]{64}\Z")
        url = str(own["tenant_entry_owner_program_url"])
        self.assertTrue(
            url.startswith(
                "https://raw.githubusercontent.com/branchLeft/ghost-platform/"
                "{{ tenant_entry_owner_ghost_commit }}/"
            )
        )
        self.assertTrue(url.endswith("/adapters/sso/scripts/provision-owner.mjs"))
        self.assertEqual(
            os.path.basename(str(own["tenant_entry_owner_program"])),
            "provision-owner.mjs",
        )

    def test_node_is_the_pin_broker_deploy_holds(self) -> None:
        # ANS-12: no role imports another, so the version and both digests are copies, and
        # held to the original here. Every digest is a published sha256 and the fetch is https.
        own = self.variables("tenant_entry")
        broker: dict[str, object] = YAML(typ="safe").load(
            (ROLES / "broker_deploy" / "defaults" / "main.yml").read_text(encoding="utf-8")
        )
        self.assertEqual(own["tenant_entry_node_version"], broker["broker_deploy_node_version"])
        self.assertEqual(own["tenant_entry_node_checksums"], broker["broker_deploy_node_checksums"])
        self.assertEqual(own["tenant_entry_node_base_url"], broker["broker_deploy_node_base_url"])
        self.assertTrue(str(own["tenant_entry_node_base_url"]).startswith("https://"))
        checksums = own["tenant_entry_node_checksums"]
        self.assertIsInstance(checksums, dict)
        if not isinstance(checksums, dict):
            self.fail("tenant_entry_node_checksums is not a mapping")
        for arch, digest in checksums.items():
            self.assertRegex(str(digest), r"\Asha256:[0-9a-f]{64}\Z", arch)
        machines = own["tenant_entry_node_arch_by_machine"]
        self.assertIsInstance(machines, dict)
        if not isinstance(machines, dict):
            self.fail("tenant_entry_node_arch_by_machine is not a mapping")
        self.assertEqual(set(machines.values()), set(checksums))

    def test_the_sudoers_grant_and_the_forced_command_name_the_entry_program_only(self) -> None:
        # Installing node and the owner script must not give the account anything beyond the one
        # program: neither path appears in a sudoers line or in the key options.
        own = self.variables("tenant_entry")
        lines = [str(line) for line in own["tenant_entry_sudoers_lines"]]  # type: ignore[attr-defined]
        self.assertEqual(len(lines), 2)
        grants = [line for line in lines if "NOPASSWD" in line]
        self.assertEqual(
            grants,
            [
                "{{ tenant_entry_user }} ALL=(root) NOPASSWD: "
                "{{ tenant_entry_program }} {{ tenant_entry_serve_flag }}"
            ],
        )
        for needle in ("node", "provision-owner", "docker", "platform-provision"):
            for line in [*lines, str(own["tenant_entry_key_options"])]:
                self.assertNotIn(needle, line)

    def test_the_stack_paths_and_modes_are_the_ones_tenant_compose_writes(self) -> None:
        compose = self.variables("tenant_compose")
        paths = entry.Paths()
        self.assertEqual(paths.opt_dir, compose["tenant_compose_stack_root"])
        self.assertEqual(paths.etc_dir, compose["tenant_compose_config_root"])
        tasks = (ROLES / "tenant_compose" / "tasks" / "_stack.yml").read_text(encoding="utf-8")
        for text in ("dest: '{{ tenant_compose_project_dir }}/compose.yml'", "mode: '0644'"):
            self.assertIn(text, tasks)
        self.assertEqual((entry.COMPOSE_MODE, entry.STACK_DIR_MODE), (0o644, 0o755))

    def test_the_first_pin_is_never_this_programs_to_write(self) -> None:
        # The pin is branchleft-deploy's, written after it verifies the attestation. The stack
        # step does not name the pin file, and the program writes no IMAGE= line of its own.
        source = inspect.getsource(entry)
        for name in ("step_stack", "build_stack", "stage_file", "place_file"):
            for needle in ("image_env_path", ".image.env"):
                self.assertNotIn(needle, inspect.getsource(getattr(entry, name)), name)
        self.assertEqual(source.count("IMAGE="), 1)  # the judge's placeholder, never written.
        self.assertFalse(hasattr(entry, "IMAGE_ENV_MODE"))
        self.assertFalse(hasattr(entry, "TENANT_IMAGE_PATTERN"))

    def test_a_unit_with_no_pin_does_not_start(self) -> None:
        # The compose unit asserts the pin file exists, so a stack with a compose file and no pin
        # (what `stack` leaves, and what `enable` enables) stays inactive until branchleft-deploy
        # has verified an image and written one. No leading dash: the pin is mandatory.
        unit = ROLES.parent.parent / "hetzner" / "provision" / "branchleft-compose@.service"
        lines = unit.read_text(encoding="utf-8").splitlines()
        self.assertIn("AssertPathExists=/etc/branchleft/%i.image.env", lines)
        self.assertIn("EnvironmentFile=/etc/branchleft/%i.image.env", lines)
        self.assertFalse(any(line.startswith("AssertPathExists=-") for line in lines))
        self.assertFalse(any(line.rstrip() == "AssertPathExists=" for line in lines))

    def test_the_bind_address_file_and_pattern_are_the_ones_the_role_writes(self) -> None:
        own = self.variables("tenant_entry")
        self.assertEqual(
            os.path.join(str(own["tenant_entry_register_dir"]), entry.BIND_ADDRESS_FILE),
            "/etc/branchleft/tenant-entry/bind-address",
        )
        self.assertEqual(
            own["tenant_entry_bind_address_file"],
            "{{ tenant_entry_register_dir }}/bind-address",
        )
        octet = str(own["tenant_entry_octet"])
        role_pattern = re.compile(
            str(own["tenant_entry_private_address_pattern"]).replace(
                "{{ tenant_entry_octet }}", octet
            )
        )
        samples = [
            "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.0.1", "192.168.0.1",
            "172.15.0.1", "172.32.0.1", "192.169.0.1", "11.0.0.1", "127.0.0.1", "0.0.0.0",  # noqa: S104
            "8.8.8.8", "10.0.0", "10.0.0.256", "10.0.0.1.1", "", "::1", "10.0.0.1\n",
        ]  # fmt: skip
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(
                    role_pattern.match(sample) is not None,
                    entry.BIND_ADDRESS_PATTERN.match(sample) is not None
                    and not sample.endswith("\n"),
                )

    def test_the_port_and_uid_ranges_are_inside_what_the_stack_allows(self) -> None:
        self.assertGreaterEqual(entry.PORT_BASE, 1024)
        self.assertLessEqual(entry.PORT_BASE + entry.PORT_BLOCKS * entry.PORT_BLOCK_SIZE, 65536)
        self.assertEqual((entry.UID_MIN, entry.UID_MAX), (30000, 30999))

    def test_the_program_never_names_a_start_or_a_shell(self) -> None:
        source = (ROLE / "files" / "branchleft_tenant_entry.py").read_text(encoding="utf-8")
        for needle in ("shell=True", "os.system", "--now", "eval(", "exec("):
            self.assertNotIn(needle, source)
        # Guard: `start` is named only by start_router, which starts the claim's router alone.
        self.assertEqual(source.count('"start"'), 1)
        body = source.split("def start_router")[1].split("\ndef step_enable")[0]
        self.assertIn('"start"', body)


class ImportKeyTests(EntryTestCase):
    """`import-key` makes one private key for one slug and promotion, here.

    It prints only the public half.
    """

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("secrets")
        code, _o, err = self.host.request(f"await-import {SLUG}", {"promotion": PROMOTION})
        self.assertEqual(code, 0, err)
        self.host.get_to("enable")

    def make(
        self, promotion: object = PROMOTION, attempt: object = ATTEMPT
    ) -> tuple[int, str, str]:
        return self.host.request(f"import-key {SLUG}", {"promotion": promotion, "attempt": attempt})

    def test_one_key_is_made_and_only_its_public_half_is_printed(self) -> None:
        code, out, err = self.make()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertRegex(out, r"\Aage1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\n\Z")
        public = out.strip()
        self.assertNotIn("SECRET", out + err)
        key = key_file(self.host)
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
        record = json.loads(sidecar_file(self.host).read_text())
        self.assertEqual(sorted(record), ["attempt", "expires", "promotion", "public", "slug"])
        self.assertEqual(
            (record["promotion"], record["attempt"], record["public"]), (PROMOTION, ATTEMPT, public)
        )
        self.assertGreater(record["expires"], 0)

    def test_a_second_request_never_destroys_a_live_key(self) -> None:
        first = self.make()[1].strip()
        key_bytes = key_file(self.host).read_bytes()
        self.assert_refused(self.make(attempt="attempt-2"), "key-in-use")
        self.assert_refused(self.make(promotion="promo-2"), "promotion-mismatch")
        self.assertEqual(key_file(self.host).read_bytes(), key_bytes)
        record = json.loads(sidecar_file(self.host).read_text())
        self.assertEqual((record["public"], record["promotion"]), (first, PROMOTION))

    def test_a_repeated_request_for_the_same_attempt_returns_the_same_public_key(self) -> None:
        code, first, err = self.make()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        key_bytes = key_file(self.host).read_bytes()
        record_bytes = sidecar_file(self.host).read_bytes()
        again = self.make()
        self.assertEqual(again[0], entry.EXIT_DONE, again[2])
        self.assertEqual(again[1], first)
        self.assertEqual(key_file(self.host).read_bytes(), key_bytes)
        self.assertEqual(sidecar_file(self.host).read_bytes(), record_bytes)
        self.assertNotIn("SECRET", again[1] + again[2])

    def test_a_promotion_name_that_is_not_plain_is_refused(self) -> None:
        for promotion in ["", "Promo", "-x", "a" * 64, "promo_1", "promo 1", 1, None]:
            with self.subTest(promotion=promotion):
                self.assert_refused(self.make(promotion), "field-promotion")
        self.assert_refused(self.host.request(f"import-key {SLUG}", {}), "payload-keys")
        self.assert_refused(
            self.host.request(f"import-key {SLUG}", {"promotion": PROMOTION, "key": "x"}),
            "payload-keys",
        )
        self.assert_refused(
            self.host.request(f"import-key {SLUG}", {"promotion": PROMOTION}), "payload-keys"
        )
        self.assertFalse(any(c.argv[0] == "/fake/age-keygen" for c in self.host.calls))

    def test_the_slug_must_be_enabled_first(self) -> None:
        self.host.enabled.discard(entry.unit_name(SLUG))
        self.assert_refused(self.make(), "enable-first")

    def test_age_missing_refuses_before_any_key_is_made(self) -> None:
        self.host.age_version_rc = 127
        self.assert_refused(self.make(), "age-missing")
        self.assertFalse(any(c.argv[0] == "/fake/age-keygen" for c in self.host.calls))
        self.assertEqual(sorted(p.name for p in self.host.import_dir.iterdir()), [])

    def test_a_failed_or_malformed_key_is_removed_and_nothing_is_printed(self) -> None:
        cases: dict[str, dict[str, object]] = {
            "program failed": {"keygen_rc": 1},
            "no public line": {"keygen_output": "AGE-SECRET-KEY-FAKE something\n"},
            "short public key": {"keygen_output": "Public key: age1short\n"},
        }
        for name, change in cases.items():
            with self.subTest(name=name):
                for attribute, value in change.items():
                    setattr(self.host, attribute, value)
                code, out, err = self.make()
                self.assertEqual((code, out), (entry.EXIT_FAILED, ""))
                self.assertEqual(err, "failed: keygen\n")
                self.assertEqual(sorted(p.name for p in self.host.import_dir.iterdir()), [])
                self.host.keygen_rc = 0
                self.host.keygen_output = None

    def test_a_directory_that_is_not_private_refuses(self) -> None:
        os.chmod(self.host.import_dir, 0o755)  # noqa: S103 - the unsafe directory the refusal is for
        self.assert_refused(self.make(), "import-dir-unsafe")
        os.chmod(self.host.import_dir, 0o700)
        self.host.import_dir.rmdir()
        self.assert_refused(self.make(), "import-dir-unsafe")

    def test_expired_keys_of_any_slug_are_removed_when_a_key_is_made(self) -> None:
        stale = self.host.import_dir / f"{OTHER}.old.a0.key"
        stale.write_text("AGE-SECRET-KEY-FAKE old\n")
        os.chmod(stale, 0o600)
        (self.host.import_dir / f"{OTHER}.old.a0.json").write_text(
            json.dumps(
                {
                    "slug": OTHER,
                    "promotion": "old",
                    "attempt": "a0",
                    "public": "age1" + "q" * 58,
                    "expires": 1,
                }
            )
        )
        self.assertEqual(self.make()[0], entry.EXIT_DONE)
        self.assertFalse(stale.exists())
        self.assertFalse((self.host.import_dir / f"{OTHER}.old.a0.json").exists())


def make_import_key(case: EntryTestCase, promotion: str = PROMOTION, attempt: str = ATTEMPT) -> str:
    """Make the slug's key for one promotion and attempt, and return its public half."""
    code, out, err = case.host.request(
        f"import-key {SLUG}", {"promotion": promotion, "attempt": attempt}
    )
    case.assertEqual(code, 0, err)
    return out.strip()


def import_stream(
    case: EntryTestCase,
    plain: bytes = BUNDLE,
    *,
    public: str | None = None,
    promotion: str = PROMOTION,
    attempt: str = ATTEMPT,
    colour: str = "a",
    demo: str = DEMO,
) -> bytes:
    """The header line and the encrypted bundle, as the controller sends them."""
    cipher = b"AGE:" + (public or case.public).encode() + b":" + plain
    header = {
        "promotion": promotion,
        "attempt": attempt,
        "colour": colour,
        "demo_origin": demo,
        "sha256": hashlib.sha256(cipher).hexdigest(),
        "length": len(cipher),
    }
    return json.dumps(header).encode() + b"\n" + cipher


def import_send(case: EntryTestCase, raw: bytes) -> tuple[int, str, str]:
    return case.host.request(f"import {SLUG}", raw=raw)


class ImportTests(EntryTestCase):
    """`import` decrypts one bundle with the slug's key, in memory, once.

    The plaintext goes into the running colour.
    """

    def setUp(self) -> None:
        super().setUp()
        prepare_import(self)

    def nothing_imported(self) -> None:
        self.assertEqual(self.host.import_argv, [])
        self.assertFalse(any(c.argv[:2] == ["/fake/age", "-d"] for c in self.host.calls))
        self.assertTrue(key_file(self.host).exists())

    def test_a_bundle_is_imported_once_and_the_key_is_destroyed(self) -> None:
        stream = import_stream(self)
        code, out, err = import_send(self, stream)
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, "counts posts=2 pages=2 members=2\nuploads 1\n")
        self.assertNotIn("TAR-PLAINTEXT", out)
        self.assertNotIn("AGE-SECRET", out + err)
        self.assertEqual(sorted(p.name for p in self.host.import_dir.iterdir()), [])
        self.assertEqual(self.host.import_stdin, BUNDLE)
        argv = self.host.import_argv[0]
        self.assertEqual(
            argv,
            [
                "/fake/docker", "exec", "-i", "-u", "30000:30000", CONTAINER_ID, "node",
                entry.IMPORT_RUNNER, "--site-url", RENDERED["url"], "--media-base", MEDIA_BASE,
                "--demo-address", DEMO, "--promotion", PROMOTION, "--attempt", ATTEMPT,
                "--sha256", header_of(stream)["sha256"],
                "--bundle", "/dev/stdin", "--marker", entry.IMPORT_MARKER,
            ],
        )  # fmt: skip
        for path in self.host.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(BUNDLE, path.read_bytes(), path.name)
        runs = len(self.host.import_argv)
        again = import_send(
            self,
            import_stream(
                self,
            ),
        )
        counts = "counts posts=2 pages=2 members=2\nuploads 1\n"
        self.assertEqual(again, (entry.EXIT_DONE, counts, ""))
        self.assertEqual(len(self.host.import_argv), runs)

    def test_each_header_field_that_is_not_plain_is_refused_before_anything_runs(self) -> None:
        good = json.loads(
            import_stream(
                self,
            ).split(b"\n", 1)[0]
        )
        cases: dict[str, object] = {
            "colour c": {**good, "colour": "c"},
            "promotion capitals": {**good, "promotion": "Promo"},
            "demo over plain http": {**good, "demo_origin": "http://demo.example.invalid"},
            "digest in capitals": {**good, "sha256": "A" * 64},
            "length zero": {**good, "length": 0},
            "length a boolean": {**good, "length": True},
            "length a string": {**good, "length": "10"},
            "length past the ceiling": {**good, "length": entry.MAX_BUNDLE_BYTES + 1},
            "a missing field": {k: v for k, v in good.items() if k != "sha256"},
            "an added field": {**good, "extra": 1},
            "attempt in capitals": {**good, "attempt": "A"},
        }
        for name, header in cases.items():
            with self.subTest(name=name):
                code, out, err = import_send(self, json.dumps(header).encode() + b"\n")
                self.assertEqual((code, out), (entry.EXIT_REFUSED, ""))
                self.assertRegex(err, r"\Arefused: (field-\w+|header-keys)\n\Z")
                self.assertNotIn("example", err)
        self.nothing_imported()

    def test_a_header_that_is_not_one_clean_line_of_json_is_refused(self) -> None:
        good = import_stream(
            self,
        )
        header_only = good.split(b"\n", 1)[0]
        cases = {
            "not json": b"not json\n",
            "a repeated key": b'{"promotion":"promo-1","promotion":"promo-1"}\n',
            "a list, not an object": b"[1,2]\n",
            "no line end": header_only,
            "longer than the header limit": b"{" + b"x" * entry.IMPORT_HEADER_LIMIT + b"\n",
        }
        expected = {
            "not json": "header-json",
            "a repeated key": "payload-not-json",
            "a list, not an object": "header-keys",
            "no line end": "header-short",
            "longer than the header limit": "header-too-large",
        }
        for name, raw in cases.items():
            with self.subTest(name=name):
                self.assert_refused(import_send(self, raw), expected[name])
        self.nothing_imported()

    def test_a_bundle_for_another_promotion_is_refused(self) -> None:
        self.assert_refused(
            import_send(self, import_stream(self, promotion="promo-2")), "promotion-mismatch"
        )
        self.nothing_imported()

    def test_a_stream_that_is_short_long_or_altered_is_refused(self) -> None:
        good = import_stream(
            self,
        )
        header, cipher = good.split(b"\n", 1)[0], good.split(b"\n", 1)[1]
        short_header = json.loads(header) | {"length": len(cipher) + 5}
        altered = bytearray(cipher)
        altered[-1] ^= 0x01
        self.assert_refused(
            import_send(self, json.dumps(short_header).encode() + b"\n" + cipher), "stream-short"
        )
        self.assert_refused(import_send(self, good + b"x"), "stream-long")
        self.assert_refused(import_send(self, header + b"\n" + bytes(altered)), "stream-sha256")
        self.nothing_imported()

    def test_a_bundle_made_to_another_key_cannot_be_decrypted_here(self) -> None:
        other = "age1" + "l" * 58  # never the first key the fake makes (that is all q)
        self.assert_refused(import_send(self, import_stream(self, public=other)), "decrypt-failed")
        self.assertEqual(self.host.import_argv, [])
        self.assertTrue(key_file(self.host).exists())

    def test_a_record_that_is_not_sound_is_swept_away_and_the_bundle_is_refused(self) -> None:
        # A record the host cannot trust is removed with its key before any use.
        # The import is refused.
        record = self.host.import_dir / f"{SLUG}.{PROMOTION}.{ATTEMPT}.json"
        good = json.loads(record.read_text())
        for name, changed in {
            "public not a key": {**good, "public": "age1short"},
            "another slug": {**good, "slug": OTHER},
            "extra field": {**good, "note": "x"},
        }.items():
            with self.subTest(name=name):
                record.write_text(json.dumps(changed))
                self.assert_refused(
                    import_send(
                        self,
                        import_stream(
                            self,
                        ),
                    ),
                    "key-missing",
                )
                self.assertEqual(sorted(p.name for p in self.host.import_dir.iterdir()), [])
                self.public = make_import_key(
                    self,
                )
        self.assertEqual(self.host.import_argv, [])

    def test_an_expired_key_is_removed_and_the_bundle_is_refused(self) -> None:
        record = self.host.import_dir / f"{SLUG}.{PROMOTION}.{ATTEMPT}.json"
        expired = json.loads(record.read_text()) | {"expires": 1}
        record.write_text(json.dumps(expired))
        self.assert_refused(
            import_send(
                self,
                import_stream(
                    self,
                ),
            ),
            "key-missing",
        )
        self.assertEqual(sorted(p.name for p in self.host.import_dir.iterdir()), [])

    def test_a_runner_missing_from_the_container_is_refused(self) -> None:
        self.host.runner_present_rc = 1
        self.assert_refused(
            import_send(
                self,
                import_stream(
                    self,
                ),
            ),
            "runner-missing",
        )
        self.nothing_imported()

    def test_the_media_base_and_address_come_from_the_rendered_stack(self) -> None:
        compose = self.host.opt / SLUG / "compose.yml"
        document = json.loads(compose.read_text())
        env = document["services"]["ghost-a"]["environment"]
        del env["storage__media__wrappedConfig__cdnUrl"]
        compose.write_text(json.dumps(document, indent=2) + "\n")
        self.assert_refused(
            import_send(
                self,
                import_stream(
                    self,
                ),
            ),
            "media-base",
        )
        env["storage__media__wrappedConfig__cdnUrl"] = "https://media.example.invalid/bucket"
        env["url"] = "http://tenant.example.invalid"
        compose.write_text(json.dumps(document, indent=2) + "\n")
        self.assert_refused(
            import_send(
                self,
                import_stream(
                    self,
                ),
            ),
            "site-address",
        )
        self.nothing_imported()

    def test_no_running_container_is_refused(self) -> None:
        self.host.containers = ""
        self.assert_refused(
            import_send(
                self,
                import_stream(
                    self,
                ),
            ),
            "container-not-running",
        )
        self.nothing_imported()

    def test_a_refused_import_names_its_step_and_keeps_the_key(self) -> None:
        self.host.import_rc = 1
        self.host.import_stderr = "site import refused at counts: posts: expected 2, found 0\n"
        code, out, err = import_send(
            self,
            import_stream(
                self,
            ),
        )
        self.assertEqual((code, out), (entry.EXIT_FAILED, ""))
        self.assertEqual(err, "failed: import\nstep=counts\n")
        self.assertTrue(key_file(self.host).exists())

    def test_a_report_that_is_not_counts_and_uploads_is_a_failed_import(self) -> None:
        for report in ["not json", '{"counts":{"posts":"2","pages":2,"members":2},"uploads":{}}']:
            with self.subTest(report=report):
                self.host.marker_text = None
                self.host.import_stdout = report
                code, _out, err = import_send(
                    self,
                    import_stream(
                        self,
                    ),
                )
                self.assertEqual(code, entry.EXIT_FAILED)
                self.assertRegex(err, r"\Afailed: import\n(step=|report\n)?\Z")
                self.assertTrue(key_file(self.host).exists())


class AwaitingTests(EntryTestCase):
    """The awaiting-import record: the one permission to import, moved one way, never removed."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("secrets")
        self.record_file = self.host.awaiting_dir / f"{SLUG}.json"

    def await_import(self, promotion: str = PROMOTION) -> tuple[int, str, str]:
        return self.host.request(f"await-import {SLUG}", {"promotion": promotion})

    def status(self) -> str:
        code, out, err = self.host.request(f"import-status {SLUG}")
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        return out.strip()

    def test_status_says_none_for_a_slug_with_no_record(self) -> None:
        self.assertEqual(self.status(), "state=none")

    def test_await_import_records_awaiting_before_any_deploy(self) -> None:
        self.assertEqual(self.await_import()[0], entry.EXIT_DONE)
        record = json.loads(self.record_file.read_text())
        self.assertEqual(
            (record["state"], record["promotion"], record["report"]),
            ("awaiting", PROMOTION, []),
        )
        self.assertEqual(self.status(), f"state=awaiting promotion={PROMOTION}")
        # The same promotion again changes nothing.
        self.assertEqual(self.await_import()[0], entry.EXIT_DONE)

    def test_a_different_promotion_cannot_take_the_slug(self) -> None:
        self.await_import()
        self.assert_refused(self.await_import("promo-2"), "awaiting-exists")
        self.assertEqual(self.status(), f"state=awaiting promotion={PROMOTION}")

    def test_a_deployed_site_cannot_take_a_record(self) -> None:
        (self.host.opt / SLUG).mkdir()
        (self.host.opt / SLUG / "compose.yml").write_text("{}\n")
        self.assert_refused(self.await_import(), "already-deployed")
        self.assertFalse(self.record_file.exists())

    def test_import_key_refuses_without_a_record(self) -> None:
        self.host.get_to("enable")
        self.assert_refused(
            self.host.request(f"import-key {SLUG}", {"promotion": PROMOTION, "attempt": ATTEMPT}),
            "no-awaiting-record",
        )

    def test_an_import_into_a_site_with_no_record_is_refused(self) -> None:
        # A site made by a direct sign-up never has a record, so no key and no import can reach it.
        self.await_import()
        code, _o, err = self.host.stack(**stack_parameters(environment=RENDERED))
        self.assertEqual(code, 0, err)
        self.host.get_to("enable")
        self.public = make_import_key(self)
        self.record_file.unlink()
        self.assert_refused(import_send(self, import_stream(self)), "no-awaiting-record")
        self.assertEqual(self.host.import_argv, [])

    def test_import_key_refuses_a_promotion_other_than_the_record(self) -> None:
        self.await_import()
        self.host.get_to("enable")
        self.assert_refused(
            self.host.request(f"import-key {SLUG}", {"promotion": "promo-2", "attempt": ATTEMPT}),
            "promotion-mismatch",
        )

    def test_import_key_refuses_once_the_record_has_passed(self) -> None:
        self.await_import()
        record = json.loads(self.record_file.read_text()) | {"state": "passed", "report": ["x"]}
        self.record_file.write_text(json.dumps(record))
        self.host.get_to("enable")
        self.assert_refused(
            self.host.request(f"import-key {SLUG}", {"promotion": PROMOTION, "attempt": ATTEMPT}),
            "record-passed",
        )

    def test_an_unreadable_record_is_refused_by_status_and_by_await_import(self) -> None:
        self.await_import()
        garbage_forms = ["not json\n", f'{{"slug": "{SLUG}", "promotion": "promo-1"}}\n']
        for garbage in garbage_forms:
            with self.subTest(garbage=garbage):
                self.record_file.write_text(garbage)
                self.assert_refused(self.host.request(f"import-status {SLUG}"), "record-unreadable")
                self.assert_refused(self.await_import(), "record-unreadable")

    def test_a_host_that_dies_after_the_pass_keeps_the_record_awaiting_and_the_key(self) -> None:
        self.await_import()
        code, _o, err = self.host.stack(**stack_parameters(environment=RENDERED))
        self.assertEqual(code, 0, err)
        self.host.get_to("enable")
        self.public = make_import_key(self)
        real = entry.write_record

        def dying(host: entry.Host, slug: str, record: dict[str, object]) -> None:
            if record.get("state") == "passed":
                message = "host lost power after the import passed"
                raise OSError(message)
            real(host, slug, record)

        with mock.patch.object(entry, "write_record", side_effect=dying):
            code, out, err = import_send(self, import_stream(self))
        self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: record\n"))
        self.assertEqual(json.loads(self.record_file.read_text())["state"], "awaiting")
        self.assertTrue(key_file(self.host).exists())
        # The controller asks again: the program's own marker says it passed, so nothing runs
        # again and the record moves to passed from what the marker holds.
        self.assertEqual(import_send(self, import_stream(self))[0], entry.EXIT_DONE)
        self.assertEqual(len(self.host.import_argv), 1)
        self.assertEqual(json.loads(self.record_file.read_text())["state"], "passed")
        self.assertEqual(self.status(), f"state=passed promotion={PROMOTION}")


class RunsWithStdin(EntryTestCase):
    """Helpers for a request whose stdin is a live pipe, not a finished byte string."""

    def run_with(self, command: str, stdin: IO[bytes]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = entry.serve(
            {"SSH_ORIGINAL_COMMAND": command},
            stdin,
            out,
            err,
            paths=self.host.paths,
            runner=self.host.runner,
            log=self.host.log.append,
            limits=self.limits,
        )
        return code, out.getvalue(), err.getvalue()

    limits: "entry.ImportLimits" = entry.ImportLimits()


class ImportStreamTests(RunsWithStdin):
    """The bundle is received before any lock is taken, spooled still encrypted, and bounded."""

    def setUp(self) -> None:
        super().setUp()
        prepare_import(self)

    def header_and_cipher(self) -> tuple[bytes, bytes]:
        good = import_stream(self)
        header, cipher = good.split(b"\n", 1)
        return header + b"\n", cipher

    def test_a_stalled_stream_holds_no_lock_and_is_refused_when_idle(self) -> None:
        header, cipher = self.header_and_cipher()
        read_end, write_end = os.pipe()
        self.limits = entry.ImportLimits(idle_seconds=1.0, total_seconds=30.0)
        result: dict[str, tuple[int, str, str]] = {}
        stream = os.fdopen(read_end, "rb")
        self.addCleanup(stream.close)
        self.addCleanup(os.close, write_end)

        def receiving() -> None:
            os.write(write_end, header + cipher[:10])  # then the sender stalls
            result["importing"] = self.run_with(f"import {SLUG}", stream)

        thread = threading.Thread(target=receiving, daemon=True)
        thread.start()
        time.sleep(0.2)
        status = self.host.request(f"status {SLUG}")
        self.assertNotEqual(status[0], entry.EXIT_BUSY, "a stalled stream held the host's lock")
        thread.join(timeout=20)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["importing"][0], entry.EXIT_REFUSED, result["importing"])
        self.assertEqual(result["importing"][2], "refused: stream-idle\n")
        self.assertEqual(self.host.import_argv, [])

    def test_a_stream_that_runs_past_the_total_time_is_refused(self) -> None:
        header, cipher = self.header_and_cipher()
        read_end, write_end = os.pipe()
        self.limits = entry.ImportLimits(idle_seconds=30.0, total_seconds=0.3)
        stream = os.fdopen(read_end, "rb")
        self.addCleanup(stream.close)
        self.addCleanup(os.close, write_end)
        os.write(write_end, header + cipher[:10])
        code, out, err = self.run_with(f"import {SLUG}", stream)
        self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", "refused: stream-total\n"))
        self.assertEqual(self.host.import_argv, [])

    def test_free_space_is_checked_before_any_byte_is_received(self) -> None:
        self.limits = entry.ImportLimits(free_bytes=lambda _path: 0)
        code, out, err = self.run_with(f"import {SLUG}", io.BytesIO(import_stream(self)))
        self.assertEqual((code, out, err), (entry.EXIT_REFUSED, "", "refused: disk-full\n"))
        self.assertEqual(
            sorted(p.name for p in self.host.import_dir.iterdir() if p.name.startswith(".bundle-")),
            [],
        )
        self.assertEqual(self.host.import_argv, [])

    def test_the_bundle_rests_on_disk_only_as_ciphertext_and_the_spool_is_removed(self) -> None:
        raw = import_stream(self)
        cipher = raw.split(b"\n", 1)[1]
        self.assertEqual(self.host.request(f"import {SLUG}", raw=raw)[0], entry.EXIT_DONE)
        spooled = {
            name: data
            for name, data in self.host.seen_in_import.items()
            if name.startswith(".bundle-")
        }
        self.assertEqual(
            list(spooled.values()), [cipher], "the spool must hold the ciphertext only"
        )
        for name, data in self.host.seen_in_import.items():
            if not name.startswith(".bundle-"):
                self.assertNotIn(BUNDLE, data, name)
        self.assertEqual(
            sorted(p.name for p in self.host.import_dir.iterdir() if p.name.startswith(".bundle-")),
            [],
        )

    def test_length_and_checksum_are_checked_before_decryption(self) -> None:
        header, cipher = self.header_and_cipher()
        altered = bytearray(cipher)
        altered[-1] ^= 0x01
        self.assert_refused(
            self.host.request(f"import {SLUG}", raw=header + bytes(altered)), "stream-sha256"
        )
        self.assertFalse(any(c.argv[:2] == ["/fake/age", "-d"] for c in self.host.calls))

    def test_the_bundle_ceiling_is_one_low_role_default(self) -> None:
        self.assertEqual(entry.MAX_BUNDLE_BYTES, 64 * 1024 * 1024)


class ImportStopTests(EntryTestCase):
    """A killed or timed-out import stops the program in the container, and proves it."""

    def setUp(self) -> None:
        super().setUp()
        prepare_import(self)

    def test_the_import_has_its_own_time_limit_longer_than_a_step(self) -> None:
        self.assertGreater(entry.IMPORT_TIMEOUT_SECONDS, entry.STEP_TIMEOUT_SECONDS)

    def test_a_timeout_stops_the_program_before_the_reply(self) -> None:
        self.host.import_raises = entry.FailedError("timeout")
        code, out, err = import_send(self, import_stream(self))
        self.assertEqual((code, out, err), (entry.EXIT_FAILED, "", "failed: timeout\n"))
        self.assertEqual(len(self.host.stops), 1)
        stop = self.host.stops[0]
        self.assertEqual(
            stop[:6], ["/fake/docker", "exec", "-u", "30000:30000", CONTAINER_ID, "sh"]
        )
        calls = [c.argv for c in self.host.calls]
        self.assertLess(calls.index(self.host.import_argv[0]), calls.index(stop))
        self.assertTrue(key_file(self.host).exists())

    def test_a_termination_stops_the_program_too(self) -> None:
        self.host.import_raises = entry.Terminated(15)
        code, _out, err = import_send(self, import_stream(self))
        self.assertEqual((code, err), (entry.EXIT_FAILED, "failed: terminated\n"))
        self.assertEqual(len(self.host.stops), 1)

    def test_a_program_still_running_after_the_stop_is_a_failed_stop(self) -> None:
        self.host.import_raises = entry.FailedError("timeout")
        self.host.stop_rc = 1
        code, _out, err = import_send(self, import_stream(self))
        self.assertEqual((code, err), (entry.EXIT_FAILED, "failed: stop\n"))

    def test_a_program_that_exits_normally_is_not_stopped(self) -> None:
        self.assertEqual(import_send(self, import_stream(self))[0], entry.EXIT_DONE)
        self.assertEqual(self.host.stops, [])


class ImportUserAndMediaTests(EntryTestCase):
    """The container's user and the media base come from the stack the role rendered."""

    def setUp(self) -> None:
        super().setUp()
        prepare_import(self)

    def test_a_stack_whose_user_is_not_the_claim_uid_is_refused(self) -> None:
        compose = self.host.opt / SLUG / "compose.yml"
        document = json.loads(compose.read_text())
        document["services"]["ghost-a"]["user"] = "30001:30001"
        compose.write_text(json.dumps(document, indent=2) + "\n")
        self.assert_refused(import_send(self, import_stream(self)), "stack-user")
        self.assertEqual(self.host.import_argv, [])

    def test_a_media_base_without_a_prefix_is_the_address_alone(self) -> None:
        compose = self.host.opt / SLUG / "compose.yml"
        document = json.loads(compose.read_text())
        env = document["services"]["ghost-a"]["environment"]
        del env["storage__media__wrappedConfig__tenantPrefix"]
        compose.write_text(json.dumps(document, indent=2) + "\n")
        import_send(self, import_stream(self))
        argv = self.host.import_argv[0]
        self.assertEqual(
            argv[argv.index("--media-base") + 1], "https://media.example.invalid/bucket"
        )


class ImportMarkerTests(EntryTestCase):
    """The program's own marker in the site says whether an import passed; a re-ask reads it."""

    def setUp(self) -> None:
        super().setUp()
        prepare_import(self)

    def test_a_marker_that_says_the_promotion_passed_is_the_result_and_nothing_runs(self) -> None:
        stream = import_stream(self)
        self.host.marker_text = marker_for(header_of(stream))
        code, out, err = import_send(self, stream)
        self.assertEqual(
            (code, out, err), (entry.EXIT_DONE, "counts posts=2 pages=2 members=2\nuploads 1\n", "")
        )
        self.assertEqual(self.host.import_argv, [])
        record = json.loads(self.record_file().read_text())
        self.assertEqual(record["state"], "passed")
        self.assertFalse(key_file(self.host).exists())

    def test_a_marker_that_is_not_a_pass_is_refused_and_nothing_runs(self) -> None:
        # The marker from an import that did not finish, or an empty one, is never imported over.
        for text in ["", "not json\n", json.dumps({"state": "passed", "promotion": "promo-2"})]:
            with self.subTest(text=text):
                self.host.marker_text = text
                self.assert_refused(import_send(self, import_stream(self)), "marker-present")
                self.assertEqual(self.host.import_argv, [])
                self.assertEqual(json.loads(self.record_file().read_text())["state"], "awaiting")
                self.assertTrue(key_file(self.host).exists())

    def test_a_failed_import_leaves_its_colour_in_the_record(self) -> None:
        # The program can stop after the site's pass and before the record says so. The colour is
        # written first, so the reset can find that pass in the site.
        self.host.import_rc = 7
        self.assertEqual(import_send(self, import_stream(self))[0], entry.EXIT_FAILED)
        self.assertIsNotNone(json.loads(self.record_file().read_text()).get("colour"))

    def test_a_marker_from_an_earlier_attempt_is_refused_and_nothing_runs(self) -> None:
        # Attempt 1 passed in the site, and the host died before its record said so. Its key is
        # gone (swept); attempt 2 asks again for the same promotion.
        first = import_stream(self)
        self.host.marker_text = marker_for(header_of(first))
        key_file(self.host).unlink()
        sidecar_file(self.host).unlink()
        self.public = make_import_key(self, attempt="attempt-2")
        second = import_stream(self, attempt="attempt-2")
        self.assert_refused(import_send(self, second), "marker-other-attempt")
        self.assertEqual(self.host.import_argv, [])
        self.assertEqual(json.loads(self.record_file().read_text())["state"], "awaiting")
        self.assertTrue(key_file(self.host, attempt="attempt-2").exists())

    def record_file(self) -> Path:
        return self.host.awaiting_dir / f"{SLUG}.json"


class ImportResetTests(EntryTestCase):
    """`import-reset`: the host empties a passed import itself, deciding from its own records."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("secrets")
        self.now = int(time.time())
        self.earlier = self.iso(self.now - 30 * 3600)
        code, _o, err = self.host.request(f"await-import {SLUG}", {"promotion": PROMOTION})
        self.assertEqual(code, 0, err)
        code, _o, err = self.host.stack(**stack_parameters(environment=RENDERED))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.host.request(f"enable {SLUG}")[0], 0)
        code, out, err = self.host.request(
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": ATTEMPT, "approved_at": self.earlier},
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.public = out.strip()
        code, _o, err = self.import_send(import_stream(self))
        self.assertEqual(code, entry.EXIT_DONE, err)
        self.record_file = self.host.awaiting_dir / f"{SLUG}.json"

    @staticmethod
    def iso(epoch: int) -> str:
        return datetime.fromtimestamp(epoch, UTC).isoformat()

    def import_send(self, raw: bytes) -> tuple[int, str, str]:
        return self.host.request(f"import {SLUG}", raw=raw)

    def reset(self, payload: object = None, raw: bytes | None = None) -> tuple[int, str, str]:
        if raw is None:
            document: dict[str, object] = {
                "promotion": PROMOTION,
                "approval_id": "approval-2",
                "approved_at": self.iso(self.now - 3600),
            }
            document.update(cast(dict[str, object], payload or {}))
            payload = document
        return self.host.request(f"import-reset {SLUG}", payload if raw is None else None, raw=raw)

    def assert_nothing_changed(self, result: tuple[int, str, str], reason: str) -> None:
        self.assertEqual(result[0], entry.EXIT_REFUSED)
        self.assertEqual(result[2], f"refused: {reason}\n")
        self.assertEqual(result[1], "")
        self.assertEqual(self.host.reset_argv, [])
        self.assertIsNotNone(self.host.marker_text)

    def test_a_passed_import_is_emptied_and_the_host_waits_again(self) -> None:
        code, out, err = self.reset()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-reset promotion={PROMOTION} state=awaiting\n")
        self.assertEqual(len(self.host.reset_argv), 1)
        self.assertIsNone(self.host.marker_text)
        record = json.loads(self.record_file.read_text())
        self.assertEqual((record["state"], record["report"]), ("awaiting", []))
        self.assertNotIn("approved_at", record)

    def test_a_repeated_reset_after_it_worked_says_there_is_nothing_to_reset(self) -> None:
        self.assertEqual(self.reset()[0], entry.EXIT_DONE)
        code, out, err = self.reset()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-reset promotion={PROMOTION} state=none\n")

    def test_a_published_site_with_its_record_deleted_is_refused(self) -> None:
        self.record_file.unlink()
        self.assert_nothing_changed(self.reset(), "record-missing")

    def test_a_record_that_says_unpublished_but_a_public_site_is_refused(self) -> None:
        self.host.site_out = "public\n"
        self.assert_nothing_changed(self.reset(), "site-public")

    def test_a_site_that_cannot_say_whether_it_is_private_is_refused(self) -> None:
        self.host.site_rc = 1
        self.assert_nothing_changed(self.reset(), "site-unreadable")
        self.host.site_rc = 0
        self.host.site_out = "maybe\n"
        self.assert_nothing_changed(self.reset(), "site-unreadable")

    def test_a_publish_that_was_begun_and_not_finished_is_refused(self) -> None:
        self.assertEqual(self.publishing()[0], entry.EXIT_DONE)
        self.assert_nothing_changed(self.reset(), "publishing")

    def test_a_record_that_says_published_is_refused(self) -> None:
        record = json.loads(self.record_file.read_text())
        record["published"] = True
        self.record_file.write_text(json.dumps(record))
        self.assert_nothing_changed(self.reset(), "site-published")

    def test_a_payload_with_any_other_field_or_a_missing_one_is_bad(self) -> None:
        cases = [
            {"promotion": PROMOTION, "approval_id": "a"},
            {
                "promotion": PROMOTION,
                "approval_id": "a",
                "approved_at": self.iso(self.now),
                "published": False,
            },
            {"promotion": PROMOTION, "approval_id": 1, "approved_at": self.iso(self.now)},
            {"promotion": PROMOTION, "approval_id": "a", "approved_at": "yesterday"},
            {
                "promotion": PROMOTION,
                "approval_id": "a",
                "approved_at": self.iso(self.now).replace("+00:00", ""),
            },
            {"promotion": "Not Plain", "approval_id": "a", "approved_at": self.iso(self.now)},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                self.assert_nothing_changed(
                    self.host.request(f"import-reset {SLUG}", payload), "bad-payload"
                )
        raw = b'{"promotion": "' + b"x" * 1100 + b'"}'
        self.assert_nothing_changed(self.reset(raw=raw), "bad-payload")
        self.assert_nothing_changed(self.reset(raw=b"not json"), "bad-payload")

    def test_an_awaiting_record_for_this_request_says_there_is_nothing_to_reset(self) -> None:
        record = json.loads(self.record_file.read_text())
        record["state"] = "awaiting"
        self.record_file.write_text(json.dumps(record))
        self.host.marker_text = None  # the site holds no pass
        code, out, err = self.reset()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-reset promotion={PROMOTION} state=none\n")
        self.assertEqual(self.host.reset_argv, [])

    def test_an_awaiting_reset_retires_a_failed_attempts_keys_before_it_answers(self) -> None:
        # The attempt that never passed left its key; the controller's reset at the start of the
        # next attempt must empty it, or that attempt's import-key is refused key-in-use for 7 days.
        record = json.loads(self.record_file.read_text())
        record["state"] = "awaiting"
        self.record_file.write_text(json.dumps(record))
        self.host.marker_text = None  # the site holds no pass
        code, _o, err = self.host.request(
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": "attempt-2", "approved_at": self.earlier},
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertNotEqual(list(self.host.import_dir.glob(f"{SLUG}.*")), [])
        code, out, err = self.reset()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-reset promotion={PROMOTION} state=none\n")
        self.assertEqual(list(self.host.import_dir.glob(f"{SLUG}.*")), [])
        self.assertEqual(self.host.reset_argv, [])
        code, _o, err = self.host.request(
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": "attempt-3", "approved_at": self.earlier},
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))

    def test_a_same_second_change_with_the_same_counts_is_used_and_refused(self) -> None:
        # The site changed after the pass, in the same second the pass was written, and its counts
        # did not move: the newest change time is the only thing that says so.
        passed_second = json.loads(self.record_file.read_text())["passed_at"][:19] + "Z"
        self.host.state_out = json.dumps(
            {
                "counts": {"posts": 2, "pages": 2, "members": 2},
                "newest": passed_second,
                "hashes": {},
            }
        )
        self.assert_nothing_changed(self.reset(), "site-used")

    def test_a_reset_that_failed_in_the_site_is_finished_by_the_next_call(self) -> None:
        # The site's runner emptied part of the site and then failed. Its counts no longer match
        # the import's, so the second lock would refuse site-used for ever. The next call, with the
        # same approval, finishes the reset instead.
        self.host.reset_rc = 7
        self.assertEqual(self.reset()[0], entry.EXIT_FAILED)
        self.host.state_out = json.dumps(
            {"counts": {"posts": 0, "pages": 0, "members": 0}, "newest": None, "hashes": {}}
        )
        self.host.reset_rc = 0
        code, out, err = self.reset()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-reset promotion={PROMOTION} state=awaiting\n")
        record = json.loads(self.record_file.read_text())
        self.assertEqual(record["state"], "awaiting")
        self.assertNotIn("resetting", record)

    def test_a_different_approval_cannot_finish_an_interrupted_reset(self) -> None:
        self.host.reset_rc = 7
        self.assertEqual(self.reset()[0], entry.EXIT_FAILED)
        self.host.reset_rc = 0
        self.host.reset_argv.clear()
        self.assert_nothing_changed(self.reset({"approval_id": "approval-3"}), "reset-unfinished")

    def test_every_call_to_the_site_runner_goes_through_node(self) -> None:
        # The runner is a JavaScript file: run directly it cannot start in the container.
        self.reset()
        # A run names the runner and then its flag; `test -f` on the file is not a run.
        runner_calls = [
            c.argv
            for c in self.host.calls
            if entry.IMPORT_RUNNER in c.argv
            and c.argv[-1] != entry.IMPORT_RUNNER
            and c.argv[c.argv.index(entry.IMPORT_RUNNER) + 1].startswith("--")
        ]
        self.assertGreaterEqual(len(runner_calls), 4)
        for argv in runner_calls:
            with self.subTest(argv=argv):
                self.assertEqual(argv[argv.index(entry.IMPORT_RUNNER) - 1], "node")

    def awaiting_record(self) -> None:
        record = json.loads(self.record_file.read_text())
        record["state"] = "awaiting"
        self.record_file.write_text(json.dumps(record))

    def test_an_awaiting_reset_empties_a_pass_the_record_never_took(self) -> None:
        # The import passed in the site, then the host stopped before the record said so. Attempt 2
        # asks to reset: the site's marker is the pass, and it is emptied as an unpublished import.
        self.awaiting_record()
        self.host.marker_text = runner_marker(PROMOTION)
        code, out, err = self.reset()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-reset promotion={PROMOTION} state=awaiting\n")
        self.assertEqual(len(self.host.reset_argv), 1)
        self.assertEqual(json.loads(self.record_file.read_text())["state"], "awaiting")

    def test_a_stranded_pass_whose_site_counts_changed_is_used_and_refused(self) -> None:
        # The stranded pass's marker holds the counts it left; the site now holds other counts.
        self.awaiting_record()
        self.host.marker_text = runner_marker(PROMOTION)
        self.host.state_out = (
            json.dumps(
                {"counts": {"posts": 3, "pages": 2, "members": 2}, "newest": None, "hashes": {}}
            )
            + "\n"
        )
        self.assert_nothing_changed(self.reset(), "site-used")

    def test_an_awaiting_reset_with_another_promotions_marker_answers_none(self) -> None:
        self.awaiting_record()
        self.host.marker_text = runner_marker("promo-2")
        code, out, err = self.reset()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-reset promotion={PROMOTION} state=none\n")
        self.assertEqual(self.host.reset_argv, [])

    def test_a_repeat_refuses_a_site_that_grew_since_the_first_run(self) -> None:
        # The first run recorded 2/2/2 before it emptied anything, then failed. Someone added a post
        # in the meantime: the repeat must not finish the reset over it.
        self.host.reset_rc = 7
        self.assertEqual(self.reset()[0], entry.EXIT_FAILED)
        self.host.state_out = json.dumps(
            {"counts": {"posts": 3, "pages": 2, "members": 2}, "newest": None, "hashes": {}}
        )
        self.host.reset_rc = 0
        self.host.reset_argv.clear()
        self.assert_nothing_changed(self.reset(), "reset-site-changed")
        self.assertEqual(self.host.reset_argv, [])

    def test_import_publishing_is_refused_while_a_reset_is_under_way(self) -> None:
        self.host.reset_rc = 7
        self.assertEqual(self.reset()[0], entry.EXIT_FAILED)
        self.host.reset_rc = 0
        self.assert_refused(
            self.host.request(
                f"import-publishing {SLUG}", {"promotion": PROMOTION, "approval_id": "approval-2"}
            ),
            "reset-in-progress",
        )
        self.assertEqual(json.loads(self.record_file.read_text())["state"], "passed")

    def test_an_import_is_refused_while_a_reset_is_under_way(self) -> None:
        record = json.loads(self.record_file.read_text())
        record["resetting"] = "approval-2"
        record["reset_counts"] = {"posts": 2, "pages": 2, "members": 2}
        self.record_file.write_text(json.dumps(record))
        self.host.import_argv.clear()
        self.assert_refused(self.import_send(import_stream(self)), "reset-in-progress")
        self.assertEqual(self.host.import_argv, [])

    def interrupted_reset_then(self, counts: dict[str, int], newest: str) -> None:
        """A reset whose first run stopped after the pass was recorded, then the site as it is."""
        before = "2026-12-20T04:00:00+00:00"
        record = json.loads(self.record_file.read_text())
        record["site_newest"] = before
        self.record_file.write_text(json.dumps(record))
        self.host.state_out = json.dumps(
            {"counts": {"posts": 2, "pages": 2, "members": 2}, "newest": before, "hashes": {}}
        )
        self.host.reset_rc = 7
        self.assertEqual(self.reset()[0], entry.EXIT_FAILED)
        self.host.state_out = json.dumps({"counts": counts, "newest": newest, "hashes": {}})
        self.host.reset_rc = 0
        self.host.reset_argv.clear()

    def test_a_repeat_refuses_a_post_edited_after_the_first_run_with_equal_counts(self) -> None:
        self.interrupted_reset_then(
            {"posts": 2, "pages": 2, "members": 2}, "2026-12-20T04:30:00+00:00"
        )
        self.assert_nothing_changed(self.reset(), "reset-site-changed")
        self.assertEqual(self.host.reset_argv, [])

    def test_a_repeat_refuses_a_post_added_after_the_first_run(self) -> None:
        self.interrupted_reset_then(
            {"posts": 3, "pages": 2, "members": 2}, "2026-12-20T04:30:00+00:00"
        )
        self.assert_nothing_changed(self.reset(), "reset-site-changed")
        self.assertEqual(self.host.reset_argv, [])

    def test_a_repeat_refuses_a_member_added_after_the_first_run(self) -> None:
        self.interrupted_reset_then(
            {"posts": 2, "pages": 2, "members": 3}, "2026-12-20T04:30:00+00:00"
        )
        self.assert_nothing_changed(self.reset(), "reset-site-changed")
        self.assertEqual(self.host.reset_argv, [])

    def test_a_repeat_refuses_a_setting_changed_after_the_first_run(self) -> None:
        self.interrupted_reset_then(
            {"posts": 2, "pages": 2, "members": 2}, "2026-12-20T04:30:00+00:00"
        )
        self.assert_nothing_changed(self.reset(), "reset-site-changed")
        self.assertEqual(self.host.reset_argv, [])

    def test_a_repeat_that_only_finds_the_site_smaller_finishes_the_reset(self) -> None:
        # Emptying removes rows and never moves the newest change time forward.
        self.interrupted_reset_then(
            {"posts": 0, "pages": 1, "members": 0}, "2026-12-20T04:00:00+00:00"
        )
        code, out, err = self.reset()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-reset promotion={PROMOTION} state=awaiting\n")

    def test_an_unreadable_record_is_refused_by_name(self) -> None:
        self.record_file.write_text("{ not json")
        self.assert_nothing_changed(self.reset(), "record-unreadable")

    def test_an_import_for_another_request_is_refused(self) -> None:
        self.assert_nothing_changed(self.reset({"promotion": "promo-9"}), "other-request")

    def test_a_site_that_was_published_is_never_emptied(self) -> None:
        record = json.loads(self.record_file.read_text())
        record["published"] = True
        self.record_file.write_text(json.dumps(record))
        self.assert_nothing_changed(self.reset(), "site-published")

    def test_a_record_that_does_not_say_unpublished_is_refused(self) -> None:
        record = json.loads(self.record_file.read_text())
        del record["published"]
        self.record_file.write_text(json.dumps(record))
        self.assert_nothing_changed(self.reset(), "site-published")

    def test_a_site_already_on_smtp_is_never_emptied(self) -> None:
        # Guard: mail went live for this site, so a second import could send the owner's mail.
        compose = self.host.opt / SLUG / "compose.yml"
        document = json.loads(compose.read_text())
        jmap(document, "services", "ghost-a", "environment")["mail__transport"] = "SMTP"
        compose.write_text(json.dumps(document))
        self.assert_nothing_changed(self.reset(), "site-on-smtp")

    def test_a_new_approval_no_later_than_the_earlier_one_is_refused(self) -> None:
        same = self.reset({"approved_at": self.earlier})
        self.assert_nothing_changed(same, "approval-not-later")

    def test_an_earlier_import_with_no_recorded_approval_time_is_refused(self) -> None:
        record = json.loads(self.record_file.read_text())
        del record["approved_at"]
        self.record_file.write_text(json.dumps(record))
        self.assert_nothing_changed(self.reset(), "approval-not-later")

    def test_an_approval_in_the_same_whole_second_as_the_earlier_one_is_not_later(self) -> None:
        # approved_at is whole seconds as signed: a fraction of a second later is the same second.
        second = self.now - 3600
        record = json.loads(self.record_file.read_text())
        record["approved_at"] = datetime.fromtimestamp(second, UTC).isoformat()
        self.record_file.write_text(json.dumps(record))
        whole = datetime.fromtimestamp(second, UTC).strftime("%Y-%m-%dT%H:%M:%S")
        self.assert_nothing_changed(
            self.reset(
                {"promotion": PROMOTION, "approval_id": "a2", "approved_at": whole + ".500Z"}
            ),
            "approval-not-later",
        )

    def test_an_approval_time_with_milliseconds_is_read_as_its_whole_second(self) -> None:
        record = json.loads(self.record_file.read_text())
        record["state"] = "awaiting"
        self.record_file.write_text(json.dumps(record))
        whole = datetime.fromtimestamp(self.now - 3600, UTC).strftime("%Y-%m-%dT%H:%M:%S")
        code, _o, err = self.host.request(
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": "attempt-2", "approved_at": whole + ".123Z"},
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))

    def test_a_new_approval_older_than_a_day_is_refused(self) -> None:
        self.assert_nothing_changed(
            self.reset({"approved_at": self.iso(self.now - 25 * 3600)}), "approval-expired"
        )

    def test_a_failed_container_reset_keeps_the_passed_record(self) -> None:
        self.host.reset_rc = 7
        code, _out, err = self.reset()
        self.assertEqual(code, entry.EXIT_FAILED, err)
        record = json.loads(self.record_file.read_text())
        self.assertEqual(record["state"], "passed")
        self.assertIsNotNone(self.host.marker_text)

    def publishing(
        self, promotion: str = PROMOTION, approval_id: str = "approval-2"
    ) -> tuple[int, str, str]:
        return self.host.request(
            f"import-publishing {SLUG}", {"promotion": promotion, "approval_id": approval_id}
        )

    def record(self) -> dict[str, object]:
        return cast(dict[str, object], json.loads(self.record_file.read_text()))

    def write_record(self, record: dict[str, object]) -> None:
        self.record_file.write_text(json.dumps(record))

    def test_import_publishing_moves_the_record_to_publishing_and_answers(self) -> None:
        code, out, err = self.publishing()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-publishing promotion={PROMOTION} state=publishing\n")
        self.assertEqual(self.record()["state"], "publishing")

    def test_a_kill_between_the_write_and_the_answer_is_answered_the_same_on_repeat(self) -> None:
        # The controller never saw the first answer: the record is already publishing.
        self.publishing()
        written = self.record_file.read_bytes()
        code, out, err = self.publishing()
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        self.assertEqual(out, f"import-publishing promotion={PROMOTION} state=publishing\n")
        self.assertEqual(self.record_file.read_bytes(), written)
        self.assert_nothing_changed(self.reset(), "publishing")

    def test_import_publishing_refuses_a_bad_payload_and_changes_nothing(self) -> None:
        before = self.record_file.read_bytes()
        cases: list[object] = [
            {"promotion": PROMOTION},
            {"promotion": PROMOTION, "approval_id": "a", "published": False},
            {"promotion": PROMOTION, "approval_id": 3},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                self.assertEqual(
                    self.host.request(f"import-publishing {SLUG}", payload)[2],
                    "refused: bad-payload\n",
                )
        self.assertEqual(
            self.host.request(f"import-publishing {SLUG}", raw=b"{")[2], "refused: bad-payload\n"
        )
        self.assertEqual(self.record_file.read_bytes(), before)

    def test_import_publishing_refuses_a_missing_record_another_request_and_an_unpassed_import(
        self,
    ) -> None:
        self.assertEqual(self.publishing(promotion="promo-9")[2], "refused: other-request\n")
        record = self.record()
        self.record_file.unlink()
        self.assertEqual(self.publishing()[2], "refused: record-missing\n")
        self.write_record({**record, "state": "awaiting"})
        self.assertEqual(self.publishing()[2], "refused: nothing-passed\n")
        self.assertEqual(self.record()["state"], "awaiting")

    def test_after_publishing_begins_no_import_and_no_key_is_made(self) -> None:
        self.publishing()
        code, _out, err = self.import_send(import_stream(self))
        self.assertEqual((code, err), (entry.EXIT_REFUSED, "refused: publishing\n"))
        self.assertEqual(
            self.host.request(
                f"import-key {SLUG}", {"promotion": PROMOTION, "attempt": "attempt-3"}
            )[2],
            "refused: record-passed\n",
        )

    def test_a_site_whose_counts_differ_from_the_import_is_used_and_refused(self) -> None:
        self.host.state_out = (
            json.dumps(
                {"counts": {"posts": 3, "pages": 2, "members": 2}, "newest": None, "hashes": {}}
            )
            + "\n"
        )
        self.assert_nothing_changed(self.reset(), "site-used")

    def test_a_site_changed_after_the_import_is_used_and_refused(self) -> None:
        passed = datetime.fromisoformat(str(self.record()["passed_at"]))
        newer = (passed + timedelta(minutes=1)).isoformat()
        self.host.state_out = (
            json.dumps(
                {"counts": {"posts": 2, "pages": 2, "members": 2}, "newest": newer, "hashes": {}}
            )
            + "\n"
        )
        self.assert_nothing_changed(self.reset(), "site-used")

    def test_a_site_changed_before_the_import_is_not_used(self) -> None:
        # The site's newest change at the pass is what the second lock compares against: a change
        # older than the pass that the pass already recorded is not a use of the site.
        passed = datetime.fromisoformat(str(self.record()["passed_at"]))
        older = (passed - timedelta(hours=1)).isoformat()
        record = self.record()
        record["site_newest"] = older
        self.write_record(record)
        self.host.state_out = (
            json.dumps(
                {"counts": {"posts": 2, "pages": 2, "members": 2}, "newest": older, "hashes": {}}
            )
            + "\n"
        )
        self.assertEqual(self.reset()[0], entry.EXIT_DONE)

    def test_a_site_whose_state_cannot_be_read_is_refused(self) -> None:
        self.host.state_rc = 1
        self.assert_nothing_changed(self.reset(), "site-unreadable")
        self.host.state_rc = 0
        self.host.state_out = "not json\n"
        self.assert_nothing_changed(self.reset(), "site-unreadable")

    def test_the_runners_real_state_shape_with_its_hashes_is_read(self) -> None:
        # The exact keys the site runner's --site-state prints on main: counts, newest and hashes.
        digest = hashlib.sha256(b"posts").hexdigest()
        self.host.state_out = (
            json.dumps(
                {
                    "counts": {"posts": 2, "pages": 2, "members": 2},
                    "newest": None,
                    "hashes": {"posts": digest},
                }
            )
            + "\n"
        )
        self.assertEqual(self.reset()[0], entry.EXIT_DONE)

    def test_a_site_state_whose_hashes_are_not_an_object_is_refused(self) -> None:
        digest = hashlib.sha256(b"posts").hexdigest()
        self.host.state_out = (
            json.dumps(
                {
                    "counts": {"posts": 2, "pages": 2, "members": 2},
                    "newest": None,
                    "hashes": [digest],
                }
            )
            + "\n"
        )
        self.assert_nothing_changed(self.reset(), "site-unreadable")

    def test_a_site_state_whose_hash_values_are_not_sha256_hex_is_refused(self) -> None:
        self.host.state_out = (
            json.dumps(
                {
                    "counts": {"posts": 2, "pages": 2, "members": 2},
                    "newest": None,
                    "hashes": {"posts": 12345},
                }
            )
            + "\n"
        )
        self.assert_nothing_changed(self.reset(), "site-unreadable")

    def test_a_passed_record_without_its_pass_time_is_unreadable(self) -> None:
        record = self.record()
        del record["passed_at"]
        self.write_record(record)
        self.assert_nothing_changed(self.reset(), "record-unreadable")

    def test_a_passed_record_without_its_newest_change_time_is_unreadable(self) -> None:
        # A pass kept before the newest change time was recorded. The site has no newest time
        # either, so the compare alone would match: the record itself must be refused.
        record = self.record()
        del record["site_newest"]
        self.write_record(record)
        self.host.state_out = (
            json.dumps(
                {"counts": {"posts": 2, "pages": 2, "members": 2}, "newest": None, "hashes": {}}
            )
            + "\n"
        )
        self.assert_nothing_changed(self.reset(), "record-unreadable")

    def test_a_reset_retires_the_failed_attempts_key_so_the_next_attempt_has_one_at_once(
        self,
    ) -> None:
        # A key left behind when the host died between the pass and removing it.
        key_file(self.host).write_text("AGE-SECRET-KEY-FAKE left behind\n", encoding="ascii")
        sidecar_file(self.host).write_text(
            json.dumps(
                {
                    "slug": SLUG,
                    "promotion": PROMOTION,
                    "attempt": ATTEMPT,
                    "public": self.public,
                    "expires": self.now + 7 * 24 * 3600,
                },
                sort_keys=True,
            )
        )
        self.assertEqual(self.reset()[0], entry.EXIT_DONE)
        self.assertFalse(key_file(self.host).exists())
        self.assertFalse(sidecar_file(self.host).exists())
        code, _out, err = self.host.request(
            f"import-key {SLUG}",
            {
                "promotion": PROMOTION,
                "attempt": "attempt-2",
                "approved_at": self.iso(self.now - 3600),
            },
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        # The old bundle is sealed to the key just deleted: it can never be imported.
        self.assertEqual(self.import_send(import_stream(self))[2], "refused: key-missing\n")

    def test_import_key_refuses_an_approval_time_that_is_not_a_time(self) -> None:
        code, _out, err = self.host.request(
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": "attempt-2", "approved_at": "soon"},
        )
        self.assertEqual((code, err), (entry.EXIT_REFUSED, "refused: bad-payload\n"))


# The transcript is the program's own behaviour, recorded: every import verb in order, with its
# exact arguments, standard input, standard output and exit code. The clock is fixed so the file is
# the same on every run. Set BRANCHLEFT_REGENERATE_TRANSCRIPT=1 to write it. Otherwise
# the test fails when the program's answers differ from the file.
TRANSCRIPT_PATH: Final = Path(__file__).with_name("transcripts") / "import_verbs.json"
TRANSCRIPT_CLOCK: Final = 1798000000


def transcript_iso(seconds_before: int) -> str:
    return datetime.fromtimestamp(TRANSCRIPT_CLOCK - seconds_before, UTC).isoformat()


class TranscriptTests(unittest.TestCase):
    """The import verbs, run in order by the real program, against the file that records them."""

    def new_host(self) -> FakeHost:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return FakeHost(self, Path(tmp.name))

    @staticmethod
    def call(
        host: FakeHost,
        steps: list[dict[str, object]],
        name: str,
        line: str,
        payload: object = None,
        raw: bytes | None = None,
    ) -> None:
        code, out, err = host.request(line, payload, raw=raw)
        if raw is not None:
            stdin = raw.decode("utf-8")
        elif payload is not None:
            stdin = json.dumps(payload, sort_keys=True)
        else:
            stdin = None
        steps.append(
            {"step": name, "argv": line, "stdin": stdin, "stdout": out, "stderr": err, "exit": code}
        )

    @staticmethod
    def setting(steps: list[dict[str, object]], note: str) -> None:
        steps.append({"setup": note})

    def awaited_site(self, host: FakeHost, steps: list[dict[str, object]]) -> None:
        host.get_to("secrets")
        self.call(host, steps, "await", f"await-import {SLUG}", {"promotion": PROMOTION})
        code, _o, err = host.stack(**stack_parameters(environment=RENDERED))
        self.assertEqual(code, 0, err)
        self.assertEqual(host.request(f"enable {SLUG}")[0], 0)

    def nothing_scenario(self) -> list[dict[str, object]]:
        host = self.new_host()
        host.get_to("secrets")
        steps: list[dict[str, object]] = []
        self.call(host, steps, "status with no record", f"import-status {SLUG}")
        self.call(
            host,
            steps,
            "publish with no record",
            f"import-publishing {SLUG}",
            {"promotion": PROMOTION, "approval_id": "approval-1"},
        )
        self.call(host, steps, "reset with no record", f"import-reset {SLUG}", _reset_payload())
        self.call(host, steps, "await", f"await-import {SLUG}", {"promotion": PROMOTION})
        self.call(host, steps, "status awaiting", f"import-status {SLUG}")
        self.call(host, steps, "reset awaiting", f"import-reset {SLUG}", _reset_payload())
        self.call(
            host,
            steps,
            "publish before any pass",
            f"import-publishing {SLUG}",
            {"promotion": PROMOTION, "approval_id": "approval-1"},
        )
        self.call(
            host,
            steps,
            "publish bad payload",
            f"import-publishing {SLUG}",
            {"promotion": PROMOTION},
        )
        return steps

    def publish_scenario(self) -> list[dict[str, object]]:
        host = self.new_host()
        steps: list[dict[str, object]] = []
        self.awaited_site(host, steps)
        self.call(
            host,
            steps,
            "key",
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": ATTEMPT, "approved_at": transcript_iso(3600)},
        )
        self.call(
            host,
            steps,
            "key repeat",
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": ATTEMPT, "approved_at": transcript_iso(3600)},
        )
        self.call(
            host,
            steps,
            "key bad field",
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": ATTEMPT, "published": False},
        )
        self.call(
            host,
            steps,
            "key bad time",
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": "attempt-2", "approved_at": "soon"},
        )
        self.call(host, steps, "import", f"import {SLUG}", raw=import_stream_for(public_of(steps)))
        self.call(host, steps, "status passed", f"import-status {SLUG}")
        self.call(
            host, steps, "import repeat", f"import {SLUG}", raw=import_stream_for(public_of(steps))
        )
        self.call(
            host,
            steps,
            "publish other request",
            f"import-publishing {SLUG}",
            {"promotion": "promo-9", "approval_id": "approval-2"},
        )
        self.call(
            host,
            steps,
            "publish",
            f"import-publishing {SLUG}",
            {"promotion": PROMOTION, "approval_id": "approval-2"},
        )
        self.call(
            host,
            steps,
            "publish repeat",
            f"import-publishing {SLUG}",
            {"promotion": PROMOTION, "approval_id": "approval-2"},
        )
        self.call(host, steps, "status publishing", f"import-status {SLUG}")
        self.call(
            host,
            steps,
            "import while publishing",
            f"import {SLUG}",
            raw=import_stream_for(public_of(steps)),
        )
        self.call(host, steps, "reset while publishing", f"import-reset {SLUG}", _reset_payload())
        self.call(
            host,
            steps,
            "key while publishing",
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": "attempt-2"},
        )
        return steps

    def reset_scenario(self) -> list[dict[str, object]]:
        host = self.new_host()
        steps: list[dict[str, object]] = []
        self.awaited_site(host, steps)
        self.call(
            host,
            steps,
            "key",
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": ATTEMPT, "approved_at": transcript_iso(30 * 3600)},
        )
        self.call(host, steps, "import", f"import {SLUG}", raw=import_stream_for(public_of(steps)))
        self.setting(steps, "the site answers public")
        host.site_out = "public\n"
        self.call(host, steps, "reset public site", f"import-reset {SLUG}", _reset_payload())
        host.site_out = "private\n"
        self.setting(steps, "the site cannot say whether it is private")
        host.site_rc = 1
        self.call(host, steps, "reset unreadable site", f"import-reset {SLUG}", _reset_payload())
        host.site_rc = 0
        self.setting(steps, "the site reports counts that differ from the import")
        host.state_out = (
            json.dumps(
                {"counts": {"posts": 3, "pages": 2, "members": 2}, "newest": None, "hashes": {}}
            )
            + "\n"
        )
        self.call(host, steps, "reset used site", f"import-reset {SLUG}", _reset_payload())
        host.state_out = (
            json.dumps(
                {"counts": {"posts": 2, "pages": 2, "members": 2}, "newest": None, "hashes": {}}
            )
            + "\n"
        )
        self.call(
            host,
            steps,
            "reset approval not later",
            f"import-reset {SLUG}",
            _reset_payload(approved_at=transcript_iso(30 * 3600)),
        )
        self.call(
            host,
            steps,
            "reset approval expired",
            f"import-reset {SLUG}",
            _reset_payload(approved_at=transcript_iso(25 * 3600)),
        )
        self.call(
            host, steps, "reset bad field", f"import-reset {SLUG}", _reset_payload(published=False)
        )
        self.call(
            host,
            steps,
            "reset other request",
            f"import-reset {SLUG}",
            _reset_payload(promotion="promo-9"),
        )
        self.call(host, steps, "reset", f"import-reset {SLUG}", _reset_payload())
        self.call(host, steps, "reset again", f"import-reset {SLUG}", _reset_payload())
        self.call(
            host,
            steps,
            "key for the next attempt",
            f"import-key {SLUG}",
            {"promotion": PROMOTION, "attempt": "attempt-2", "approved_at": transcript_iso(3600)},
        )
        self.call(
            host,
            steps,
            "import of the old attempt",
            f"import {SLUG}",
            raw=import_stream_for(public_of(steps)),
        )
        self.call(host, steps, "status after reset", f"import-status {SLUG}")
        return steps

    def scenarios(self) -> dict[str, list[dict[str, object]]]:
        return {
            "nothing_to_reset": self.nothing_scenario(),
            "publish": self.publish_scenario(),
            "reset": self.reset_scenario(),
        }

    def test_the_program_answers_as_its_recorded_transcript(self) -> None:
        with mock.patch("time.time", return_value=float(TRANSCRIPT_CLOCK)):
            generated = self.scenarios()
        document = {
            "about": "Recorded by the real program with fake age, docker and runner programs; "
            "regenerate with BRANCHLEFT_REGENERATE_TRANSCRIPT=1.",
            "scenarios": generated,
        }
        text = json.dumps(document, indent=2, sort_keys=True) + "\n"
        if os.environ.get("BRANCHLEFT_REGENERATE_TRANSCRIPT") == "1":
            TRANSCRIPT_PATH.parent.mkdir(parents=True, exist_ok=True)
            TRANSCRIPT_PATH.write_text(text, encoding="utf-8")
        self.assertTrue(TRANSCRIPT_PATH.is_file(), "the transcript file is missing")
        self.assertEqual(json.loads(TRANSCRIPT_PATH.read_text(encoding="utf-8")), document)


def _reset_payload(**changes: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "promotion": PROMOTION,
        "approval_id": "approval-2",
        "approved_at": transcript_iso(3600),
    }
    payload.update(changes)
    return payload


def public_of(steps: list[dict[str, object]]) -> str:
    """The public key the host printed for the first import-key of a scenario."""
    key = next(step for step in steps if step.get("step") == "key")
    return str(key["stdout"]).strip()


def import_stream_for(public: str) -> bytes:
    """The header and the encrypted bundle, sealed to the public key the host made."""
    cipher = b"AGE:" + public.encode() + b":" + BUNDLE
    header = {
        "promotion": PROMOTION,
        "attempt": ATTEMPT,
        "colour": "a",
        "demo_origin": DEMO,
        "sha256": hashlib.sha256(cipher).hexdigest(),
        "length": len(cipher),
    }
    return json.dumps(header).encode() + b"\n" + cipher


def marker_from_run(args: list[str]) -> str:
    """The marker the runner writes on a pass: the promotion, attempt and digest it was given."""

    def value(flag: str) -> str:
        return args[args.index(flag) + 1]

    return json.dumps(
        {
            "state": "passed",
            "promotion": value("--promotion"),
            "attempt": value("--attempt"),
            "sha256": value("--sha256"),
            "counts": {"posts": 2, "pages": 2, "members": 2},
            "uploads": {"images/a.png": "https://m/a"},
        }
    )


def runner_marker(promotion: str) -> str:
    """The start marker ghost-platform's runner leaves on a pass: `passed` holds the counts."""
    return json.dumps(
        {
            "version": 1,
            "promotion": promotion,
            "baseline": {"posts": [], "tags": [], "newsletters": [], "labels": [], "files": []},
            "passed": {"posts": 2, "pages": 2, "members": 2},
            "resetting": None,
        }
    )


def header_of(raw: bytes) -> dict[str, object]:
    return cast(dict[str, object], json.loads(raw.split(b"\n", 1)[0]))


def marker_for(header: Mapping[str, object]) -> str:
    """The start marker the runner writes for a pass: its promotion, attempt and bundle digest."""
    return json.dumps(
        {
            "state": "passed",
            "promotion": header["promotion"],
            "attempt": header["attempt"],
            "sha256": header["sha256"],
            "counts": {"posts": 2, "pages": 2, "members": 2},
            "uploads": {"images/a.png": "https://m/a"},
        }
    )


class ContainerImportTests(EntryTestCase):
    """The real verb, against a container started from the rendered compose file.

    Docker and the stack are real. age is the unit tests' stand-in, because no age binary can run
    here. The image is ghost's own image with a small runner in place of the program: the test
    shows the verb runs as the tenant's uid, passes the media base from the rendered stack, and
    gets the marker written by that uid. It runs only with BRANCHLEFT_TENANT_ENTRY_DOCKER=1.
    """

    def setUp(self) -> None:
        super().setUp()
        if os.environ.get("BRANCHLEFT_TENANT_ENTRY_DOCKER") != "1":
            self.skipTest("set BRANCHLEFT_TENANT_ENTRY_DOCKER=1 to run the container test")
        docker = shutil.which("docker")
        if docker is None:
            self.skipTest("docker is not installed")
        self.docker = docker
        self.host.real_docker = docker
        self.host.paths = dataclasses.replace(self.host.paths, docker=docker)
        self.run_id = os.urandom(4).hex()
        self.image = f"branchleft-tenant-entry-standin:{self.run_id}"
        self.volumes = [f"ghost-{SLUG}-{kind}" for kind in ("content", "adapters", "metrics")]
        self.compose = self.host.opt / SLUG / "compose.yml"
        self.override_dir = Path(self._tmp.name) / "override"
        self.override_dir.mkdir()
        self.override = self.override_dir / "compose.override.yml"
        self.override.write_text("services:\n  ghost-a:\n    ports: !reset []\n", encoding="utf-8")
        self.addCleanup(self.tear_down)

    def run_docker(
        self, *args: str, env: Mapping[str, str] | None = None, input_text: str | None = None
    ) -> str:
        done = subprocess.run(  # noqa: S603 - the docker binary the test found, fixed arguments.
            [self.docker, *args],
            check=False,
            capture_output=True,
            text=True,
            input=input_text,
            env={**os.environ, **(env or {})},
            timeout=600,
        )
        if done.returncode != 0:
            self.fail(f"docker {args[0]} failed: {done.stderr[-800:]}")
        return done.stdout

    def tear_down(self) -> None:
        if self.compose.exists():
            subprocess.run(  # noqa: S603
                [
                    self.docker,
                    "compose",
                    "-p",
                    SLUG,
                    "-f",
                    str(self.compose),
                    "-f",
                    str(self.override),
                    "down",
                    "-v",
                    "--remove-orphans",
                ],
                check=False,
                capture_output=True,
                env={**os.environ, "IMAGE": self.image},
                timeout=300,
            )
        for volume in self.volumes:
            subprocess.run(  # noqa: S603
                [self.docker, "volume", "rm", volume], check=False, capture_output=True, timeout=120
            )
        subprocess.run(  # noqa: S603
            [self.docker, "image", "rm", "-f", self.image],
            check=False,
            capture_output=True,
            timeout=120,
        )

    def build_standin(self) -> None:
        context = Path(self._tmp.name) / "standin"
        context.mkdir()
        (context / "Dockerfile").write_text(
            "FROM ghost:6.79.0-alpine3.23\n"
            "RUN mkdir -p /opt/branchleft/export-bundler\n"
            "COPY site-import.cjs /opt/branchleft/export-bundler/site-import.cjs\n"
            # The test's own umask is the verb's 077; the program must be readable by the tenant.
            "RUN chmod 0644 /opt/branchleft/export-bundler/site-import.cjs\n"
            "ENTRYPOINT []\n"
            'CMD ["sh", "-c", "while :; do sleep 3600; done"]\n',
            encoding="utf-8",
        )
        (context / "site-import.cjs").write_text(STANDIN_RUNNER, encoding="utf-8")
        self.run_docker("build", "-q", "-t", self.image, str(context))

    def test_the_verb_imports_into_a_container_started_from_the_rendered_stack(self) -> None:
        self.host.get_to("secrets")
        code, _o, err = self.host.request(f"await-import {SLUG}", {"promotion": PROMOTION})
        self.assertEqual(code, 0, err)
        code, _o, err = self.host.stack(**stack_parameters(mail=False, environment=RENDERED))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.host.request(f"enable {SLUG}")[0], 0)
        code, out, err = self.host.request(
            f"import-key {SLUG}", {"promotion": PROMOTION, "attempt": ATTEMPT}
        )
        self.assertEqual(code, 0, err)
        self.public = out.strip()
        uid = self.host.claims[SLUG]
        self.build_standin()
        for volume in self.volumes:
            self.run_docker("volume", "create", volume)
        # What the provisioning program does for a tenant's volumes: give them to the tenant's uid.
        self.run_docker(
            "run",
            "--rm",
            "--name",
            f"branchleft-test-chown-{self.run_id}",
            "-v",
            f"{self.volumes[0]}:/v",
            "-v",
            f"{self.volumes[2]}:/m",
            "alpine:3.23",
            "sh",
            "-c",
            f"chown -R {uid}:{uid} /v /m",
        )
        self.run_docker(
            "compose",
            "-p",
            SLUG,
            "-f",
            str(self.compose),
            "-f",
            str(self.override),
            "up",
            "-d",
            env={"IMAGE": self.image},
        )
        container = self.run_docker(
            "ps",
            "--quiet",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={SLUG}",
            "--filter",
            "label=com.docker.compose.service=ghost-a",
        ).strip()
        self.assertRegex(container, r"\A[0-9a-f]{64}\Z")
        code, out, err = import_send(self, import_stream(self))
        self.assertEqual(
            (code, out, err), (entry.EXIT_DONE, "counts posts=0 pages=0 members=0\nuploads 0\n", "")
        )
        marker = json.loads(self.run_docker("exec", container, "cat", entry.IMPORT_MARKER))
        self.assertEqual(marker["uid"], uid)
        self.assertEqual(marker["bytes"], len(BUNDLE))
        argv = marker["argv"]
        self.assertEqual(argv[argv.index("--media-base") + 1], MEDIA_BASE)
        self.assertEqual(argv[argv.index("--site-url") + 1], RENDERED["url"])


STANDIN_RUNNER = """\
const fs = require('fs');
const path = require('path');
const argv = process.argv.slice(2);
const at = (name) => argv[argv.indexOf(name) + 1];
if (argv.includes('--site-state')) {
  const empty = { counts: { posts: 0, pages: 0, members: 0 }, newest: null, hashes: {} };
  process.stdout.write(JSON.stringify(empty) + '\\n');
  process.exit(0);
}
const bundle = fs.readFileSync(at('--bundle'));
const marker = at('--marker');
fs.mkdirSync(path.dirname(marker), { recursive: true });
const counts = { posts: 0, pages: 0, members: 0 };
const record = {
  state: 'passed', promotion: at('--promotion'), attempt: at('--attempt'),
  sha256: at('--sha256'), counts, uploads: {}, uid: process.getuid(), bytes: bundle.length, argv,
};
fs.writeFileSync(marker, JSON.stringify(record), { flag: 'wx' });
process.stdout.write(JSON.stringify({ counts, uploads: {} }) + '\\n');
"""


if __name__ == "__main__":
    unittest.main()


# ----- prefetch with the offline switch on: the proof is staged, verified offline, recorded -----

REPO_ROOT = Path(__file__).resolve().parents[5]
DEPLOY_WRAPPER = REPO_ROOT / "hetzner" / "provision" / "branchleft_deploy.py"
SIGNER = "branchLeft/ghost-platform/.github/workflows/registry-push.yml"
REPO = "branchLeft/ghost-platform"

# A stand-in for `gh attestation verify`: it checks the subject, the repository and the signer the
# bundle's first line names against the manifest file and the flags it is given, and nothing else.
FAKE_GH = f"""#!{sys.executable} -I
import hashlib, json, sys
args = sys.argv[1:]
def opt(name):
    return args[args.index(name) + 1]
manifest = open(args[2], "rb").read()
header = json.loads(open(opt("--bundle"), "rb").readline())
if header["subject"] != hashlib.sha256(manifest).hexdigest():
    print("subject does not match the manifest", file=sys.stderr)
    sys.exit(1)
if header["repo"] != opt("--repo") or header["signer"] != opt("--signer-workflow"):
    print("not attested by " + opt("--signer-workflow"), file=sys.stderr)
    sys.exit(1)
sys.exit(0)
"""


def make_bundle(subject: str, repo: str = REPO, signer: str = SIGNER) -> bytes:
    header = {"repo": repo, "signer": signer, "subject": subject}
    return (json.dumps(header, sort_keys=True) + "\n" + "signed bundle body\n").encode()


class ProofPrefetchTests(EntryTestCase):
    def setUp(self) -> None:
        super().setUp()
        root = self.host.root
        self.staging = root / "staging"
        self.trusted = root / "attestation" / "trusted_root.jsonl"
        self.trusted.parent.mkdir()
        os.chmod(self.trusted.parent, 0o755)  # noqa: S103
        self.trusted.write_text("{}\n", encoding="ascii")
        os.chmod(self.trusted, 0o644)
        self.gh = root / "gh"
        self.gh.write_text(FAKE_GH, encoding="ascii")
        os.chmod(self.gh, 0o755)  # noqa: S103
        self.manifest = b'{"schemaVersion":2,"fake":"ghost-tenant manifest"}\n'
        self.digest = hashlib.sha256(self.manifest).hexdigest()
        self.image = f"ghcr.io/branchleft/ghost-tenant@sha256:{self.digest}"
        self.host.paths = dataclasses.replace(
            self.host.paths,
            staging_dir=str(self.staging),
            trusted_root=str(self.trusted),
            gh_bin=str(self.gh),
            deploy_wrapper=str(DEPLOY_WRAPPER),
        )
        switch_dir = self.host.etc / "tenant-attestation"
        switch_dir.mkdir()
        (switch_dir / "enabled").write_text("on\n", encoding="ascii")

    def request(self, payload: object) -> tuple[int, str, str]:
        return self.host.request(f"prefetch {SLUG}", raw=json.dumps(payload).encode())

    def proof(self, **changes: object) -> dict[str, object]:
        fields: dict[str, object] = {
            "image": self.image,
            "manifest": base64.b64encode(self.manifest).decode("ascii"),
            "bundle": base64.b64encode(make_bundle(self.digest)).decode("ascii"),
        }
        fields.update(changes)
        return fields

    def record(self) -> dict[str, object]:
        path = self.host.etc / "tenant-attestation" / f"{self.digest}.json"
        loaded: dict[str, object] = json.loads(path.read_text(encoding="ascii"))
        return loaded

    def staged_names(self) -> list[str]:
        return sorted(p.name for p in self.staging.iterdir()) if self.staging.exists() else []

    def test_a_good_proof_passes_is_staged_whole_and_recorded(self) -> None:
        code, out, err = self.request(self.proof())
        self.assertEqual(
            (code, out, err),
            (entry.EXIT_DONE, f"attestation=pass digest=sha256:{self.digest}\nprefetch=done\n", ""),
        )
        self.assertEqual(self.staged_names(), [self.digest])
        staged = sorted(p.name for p in (self.staging / self.digest).iterdir())
        self.assertEqual(staged, ["bundle.jsonl", "manifest.json"])
        self.assertEqual(self.record()["verdict"], "pass")

    def test_a_missing_proof_is_refused(self) -> None:
        fields = self.proof()
        del fields["bundle"]
        self.assert_refused(self.request(fields), "proof-missing")
        self.assertEqual(self.staged_names(), [])

    def test_an_altered_bundle_is_refused_and_leaves_nothing_staged(self) -> None:
        tampered = make_bundle("0" * 64)
        self.assert_refused(
            self.request(self.proof(bundle=base64.b64encode(tampered).decode("ascii"))),
            "proof-verify",
        )
        self.assertEqual(self.staged_names(), [])
        self.assertEqual(self.record()["verdict"], "fail")

    def test_an_altered_manifest_is_refused_for_its_digest(self) -> None:
        altered = self.manifest + b" "
        self.assert_refused(
            self.request(self.proof(manifest=base64.b64encode(altered).decode("ascii"))),
            "proof-digest",
        )
        self.assertEqual(self.staged_names(), [])

    def test_a_proof_for_another_repository_is_refused(self) -> None:
        other = make_bundle(self.digest, repo="branchLeft/someone-else")
        self.assert_refused(
            self.request(self.proof(bundle=base64.b64encode(other).decode("ascii"))),
            "proof-verify",
        )
        self.assertEqual(self.staged_names(), [])

    def test_a_proof_for_a_different_digest_is_refused(self) -> None:
        other = "f" * 64
        self.assert_refused(
            self.request(self.proof(image=f"ghcr.io/branchleft/ghost-tenant@sha256:{other}")),
            "proof-digest",
        )
        self.assertEqual(self.staged_names(), [])

    def test_a_proof_that_is_not_base64_is_refused(self) -> None:
        self.assert_refused(self.request(self.proof(bundle="not base64 !!")), "proof-encoding")

    def test_an_oversized_request_is_refused_before_anything_is_written(self) -> None:
        big = base64.b64encode(b"x" * (entry.MAX_PAYLOAD + 1)).decode("ascii")
        self.assert_refused(self.request(self.proof(manifest=big)), "payload-too-large")
        self.assertEqual(self.staged_names(), [])

    def test_checking_a_proof_asks_nothing_of_the_network(self) -> None:
        def refuse_network(*args: object, **kwargs: object) -> None:
            self.fail("the offline check made a network call")

        with (
            mock.patch.object(socket.socket, "connect", refuse_network),
            mock.patch.object(socket, "getaddrinfo", refuse_network),
        ):
            code, out, _err = self.request(self.proof())
        self.assertEqual(
            (code, out),
            (entry.EXIT_DONE, f"attestation=pass digest=sha256:{self.digest}\nprefetch=done\n"),
        )

    def test_a_failing_proof_leaves_a_passing_one_in_place(self) -> None:
        self.assertEqual(self.request(self.proof())[0], entry.EXIT_DONE)
        before = (self.staging / self.digest / "manifest.json").read_bytes()
        tampered = make_bundle("0" * 64)
        self.assert_refused(
            self.request(self.proof(bundle=base64.b64encode(tampered).decode("ascii"))),
            "proof-verify",
        )
        self.assertEqual((self.staging / self.digest / "manifest.json").read_bytes(), before)
        self.assertEqual(self.record()["verdict"], "pass")
        self.assertEqual(self.staged_names(), [self.digest])

    def test_an_interrupted_run_leaves_no_scratch_folder_and_keeps_a_passing_proof(self) -> None:
        self.assertEqual(self.request(self.proof())[0], entry.EXIT_DONE)
        before = (self.staging / self.digest / "bundle.jsonl").read_bytes()
        newer = make_bundle(self.digest) + b"a newer, unverified bundle\n"
        with mock.patch.object(entry, "verify_proof", side_effect=entry.Terminated()):
            try:
                self.request(self.proof(bundle=base64.b64encode(newer).decode("ascii")))
            except entry.Terminated:
                pass
        self.assertEqual(self.staged_names(), [self.digest])
        self.assertEqual((self.staging / self.digest / "bundle.jsonl").read_bytes(), before)
        self.assertEqual(self.record()["verdict"], "pass")

    def test_a_repeated_passing_proof_prints_the_attestation_line_again(self) -> None:
        self.assertEqual(self.request(self.proof())[0], entry.EXIT_DONE)
        code, out, _err = self.request(self.proof())
        self.assertEqual(
            (code, out),
            (entry.EXIT_DONE, f"attestation=pass digest=sha256:{self.digest}\nprefetch=done\n"),
        )

    def test_with_the_switch_off_no_attestation_line_is_printed(self) -> None:
        (self.host.etc / "tenant-attestation" / "enabled").unlink()
        code, out, _err = self.host.request(f"prefetch {SLUG}", raw=(IMAGE_REF + "\n").encode())
        self.assertEqual((code, out), (entry.EXIT_DONE, "prefetch=done\n"))
        self.assertNotIn("attestation=", out)

    def test_the_attestation_line_is_quoted_exactly_for_the_controller(self) -> None:
        # The controller requires this exact line beside prefetch=done. The digest is a
        # literal, so the form is pinned by a quoted string, not only by the code that builds it.
        self.assertEqual(
            self.digest, "4baa14f286b081de5c1d6eaef46be0aca56de7b2f5aa9489383797e0ac3d749e"
        )
        code, out, _err = self.request(self.proof())
        self.assertEqual(code, entry.EXIT_DONE)
        self.assertEqual(
            out.splitlines(),
            [
                "attestation=pass digest=sha256:"
                "4baa14f286b081de5c1d6eaef46be0aca56de7b2f5aa9489383797e0ac3d749e",
                "prefetch=done",
            ],
        )


# Why: the code-injection settings are empty only, and a widget address is the site's own
# `<url>/bl-assets/<pinned file>`. Each refusal names its setting and never prints a value.
WIDGET_FILES = (
    "admin-toolbar.min.js",
    "announcement-bar.min.js",
    "comments-ui.min.js",
    "portal.min.js",
    "signup-form.min.js",
    "sodo-search.min.css",
    "sodo-search.min.js",
)
WIDGET_ADDRESSES = {
    "adminToolbar__url": f"{SITE_ADDRESS}/bl-assets/admin-toolbar.min.js",
    "announcementBar__url": f"{SITE_ADDRESS}/bl-assets/announcement-bar.min.js",
    "comments__url": f"{SITE_ADDRESS}/bl-assets/comments-ui.min.js",
    "portal__url": f"{SITE_ADDRESS}/bl-assets/portal.min.js",
    "signupForm__url": f"{SITE_ADDRESS}/bl-assets/signup-form.min.js",
    "sodoSearch__styles": f"{SITE_ADDRESS}/bl-assets/sodo-search.min.css",
    "sodoSearch__url": f"{SITE_ADDRESS}/bl-assets/sodo-search.min.js",
}
CODE_INJECTION = {
    "hostSettings__settingsOverrides__codeinjection_foot": "",
    "hostSettings__settingsOverrides__codeinjection_head": "",
}
TEN_NEW_NAMES = {**CODE_INJECTION, **WIDGET_ADDRESSES, "client_sentry__disabled": True}
JSDELIVR = "https://cdn.jsdelivr.net/ghost/portal@~2/umd/portal.min.js"


class ScriptSettingStackTests(EntryTestCase):
    """A first `stack` refuses a script setting that is not the empty code injection or the site's
    own widget address, by name."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")
        self.env = environment_of(stack_parameters())

    def with_env(self, **changes: object) -> dict[str, object]:
        return {**self.env, **changes}

    def test_a_code_injection_value_that_is_not_empty_is_refused_by_name(self) -> None:
        # Guard: no tenant script on the shared domain; the value is never printed.
        for name in CODE_INJECTION:
            code, _out, err = self.host.stack(
                **stack_parameters(environment=self.with_env(**{name: "<script>x()</script>"}))
            )
            self.assertEqual(
                (code, err), (entry.EXIT_REFUSED, f"refused: field-environment\nsettings: {name}\n")
            )
            self.assertNotIn("<script>", err)

    def test_empty_code_injection_values_are_accepted(self) -> None:
        code, _out, err = self.host.stack(
            **stack_parameters(environment=self.with_env(**CODE_INJECTION))
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))

    def test_a_widget_address_off_the_site_is_refused_by_name(self) -> None:
        # Guard: the default address is a CDN; the value is never printed.
        code, _out, err = self.host.stack(
            **stack_parameters(environment=self.with_env(portal__url=JSDELIVR))
        )
        self.assertEqual(
            (code, err), (entry.EXIT_REFUSED, "refused: field-environment\nsettings: portal__url\n")
        )
        self.assertNotIn("jsdelivr", err)

    def test_a_widget_address_naming_an_unpinned_file_is_refused(self) -> None:
        address = f"{SITE_ADDRESS}/bl-assets/evil.js"
        code, _out, err = self.host.stack(
            **stack_parameters(environment=self.with_env(comments__url=address))
        )
        self.assertEqual(
            (code, err),
            (entry.EXIT_REFUSED, "refused: field-environment\nsettings: comments__url\n"),
        )
        self.assertNotIn("evil.js", err)

    def test_widget_addresses_on_the_site_for_each_pinned_file_are_accepted(self) -> None:
        self.assertEqual(
            sorted(WIDGET_FILES), sorted({a.rsplit("/", 1)[1] for a in WIDGET_ADDRESSES.values()})
        )
        code, _out, err = self.host.stack(
            **stack_parameters(environment=self.with_env(**WIDGET_ADDRESSES))
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))

    def test_a_widget_address_without_a_site_url_is_refused_by_name(self) -> None:
        env = {k: v for k, v in self.env.items() if k != "url"}
        code, _out, err = self.host.stack(
            **stack_parameters(environment={**env, **WIDGET_ADDRESSES})
        )
        self.assertEqual(
            (code, err), (entry.EXIT_REFUSED, "refused: field-environment\nsettings: url\n")
        )


class ScriptSettingRestackTests(EntryTestCase):
    """A restack may set the ten names, to their allowed values, on a site without them."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")
        self.env = environment_of(stack_parameters())
        self.env["url"] = SITE_ADDRESS
        self.assertEqual(
            self.host.stack(**stack_parameters(environment=self.env))[0], entry.EXIT_DONE
        )
        self.host.running.add(f"branchleft-compose@{SLUG}.service")
        self.compose = self.host.opt / SLUG / "compose.yml"

    def restack_with(self, environment: Mapping[str, object]) -> tuple[int, str, str]:
        return self.host.request(f"restack {SLUG}", stack_parameters(environment=dict(environment)))

    def test_a_restack_adds_all_ten_names_to_a_site_installed_without_them(self) -> None:
        installed = jmap(json.loads(self.compose.read_text()), "services", "ghost-a", "environment")
        self.assertFalse(set(TEN_NEW_NAMES) & set(installed))
        code, _out, err = self.restack_with({**self.env, **TEN_NEW_NAMES})
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        after = jmap(json.loads(self.compose.read_text()), "services", "ghost-a", "environment")
        self.assertEqual(set(TEN_NEW_NAMES) <= set(after), True)

    def test_an_old_restack_without_the_new_names_still_passes(self) -> None:
        code, _out, err = self.restack_with(self.env)
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))

    def test_a_restack_with_a_jsdelivr_widget_address_is_refused_by_name(self) -> None:
        before = self.compose.read_bytes()
        code, _out, err = self.restack_with({**self.env, "portal__url": JSDELIVR})
        self.assertEqual(
            (code, err), (entry.EXIT_REFUSED, "refused: field-environment\nsettings: portal__url\n")
        )
        self.assertNotIn("jsdelivr", err)
        self.assertEqual(self.compose.read_bytes(), before)


# Why: the names the controller sends a site at ghost-platform 029504b4, copied from its
# csp/gate/magic_link_gate.py (WIDGET_ADDRESS_KEYS, WIDGET_SWITCH_KEYS) and render-core's
# environment.ts (CODE_INJECTION_OVERRIDES). A restack of a running site must accept every one.
CONTROLLER_WIDGET_ADDRESS_KEYS = (
    "portal__url",
    "sodoSearch__url",
    "sodoSearch__styles",
    "announcementBar__url",
    "comments__url",
    "adminToolbar__url",
    "signupForm__url",
)
CONTROLLER_WIDGET_SWITCH_KEYS = (
    "client_sentry__disabled",
    "hostSettings__settingsOverrides__firstpromoter",
    "hostSettings__settingsOverrides__transistor",
)
CONTROLLER_CODE_INJECTION_KEYS = (
    "hostSettings__settingsOverrides__codeinjection_foot",
    "hostSettings__settingsOverrides__codeinjection_head",
)
CONTROLLER_SENT = (
    CONTROLLER_WIDGET_ADDRESS_KEYS + CONTROLLER_WIDGET_SWITCH_KEYS + CONTROLLER_CODE_INJECTION_KEYS
)


class ControllerSentNamesTests(unittest.TestCase):
    """Every name the controller sends a site must be restackable and allowed, spelled as it is."""

    def test_the_controller_sends_twelve_names(self) -> None:
        self.assertEqual(len(CONTROLLER_SENT), 12)
        self.assertEqual(len(set(CONTROLLER_SENT)), 12)

    def test_every_controller_name_is_restackable(self) -> None:
        # Guard: a frozen name the controller sends would refuse a restack of a running site.
        missing = sorted(set(CONTROLLER_SENT) - entry.RESTACKABLE_SETTINGS)
        self.assertEqual(missing, [], "controller names not restackable")

    def test_every_controller_name_is_an_allowed_name(self) -> None:
        self.assertEqual(sorted(set(CONTROLLER_SENT) - entry.ENVIRONMENT_NAMES), [])

    def test_the_program_addresses_are_the_controller_addresses(self) -> None:
        self.assertEqual(set(entry.WIDGET_ADDRESS_NAMES), set(CONTROLLER_WIDGET_ADDRESS_KEYS))
        self.assertEqual(set(entry.CODE_INJECTION_NAMES), set(CONTROLLER_CODE_INJECTION_KEYS))

    def test_control_removing_one_name_is_reported(self) -> None:
        # Control: the comparison fails when one restackable name is absent.
        without = entry.RESTACKABLE_SETTINGS - {"hostSettings__settingsOverrides__transistor"}
        self.assertEqual(
            sorted(set(CONTROLLER_SENT) - without),
            ["hostSettings__settingsOverrides__transistor"],
        )


SWITCH_NAMES = (
    "client_sentry__disabled",
    "hostSettings__settingsOverrides__firstpromoter",
    "hostSettings__settingsOverrides__transistor",
)


class ScriptCheckStackTests(EntryTestCase):
    """A first `stack` takes only the values the controller sends for the switches and the
    injection boxes, and only exact widget addresses, each refusal naming its setting."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")
        self.env = environment_of(stack_parameters())

    def refused_for(self, name: str, value: object) -> tuple[int, str, str]:
        return self.host.stack(**stack_parameters(environment={**self.env, name: value}))

    def test_a_switch_with_another_value_is_refused_by_name(self) -> None:
        # Guard: the controller sends `true` for client_sentry and `false` for the two third-party
        # switches. A `true` for a third-party switch, or a secret reference, is refused by name.
        for name, bad in (
            ("client_sentry__disabled", False),
            ("hostSettings__settingsOverrides__firstpromoter", True),
            ("hostSettings__settingsOverrides__transistor", {"secret": "GHOST_SWITCH"}),
        ):
            with self.subTest(setting=name):
                code, _out, err = self.refused_for(name, bad)
                self.assertEqual(
                    (code, err),
                    (entry.EXIT_REFUSED, f"refused: field-environment\nsettings: {name}\n"),
                )
                self.assertNotIn("GHOST_SWITCH", err)

    def test_the_controllers_switch_values_are_accepted(self) -> None:
        values = {
            "client_sentry__disabled": True,
            "hostSettings__settingsOverrides__firstpromoter": False,
            "hostSettings__settingsOverrides__transistor": False,
        }
        code, _out, err = self.host.stack(**stack_parameters(environment={**self.env, **values}))
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))

    def test_a_secret_reference_as_an_injection_value_is_refused(self) -> None:
        # Guard: an injection box is empty or refused; a secret reference is never a value.
        for name in CODE_INJECTION:
            with self.subTest(setting=name):
                code, _out, err = self.refused_for(name, {"secret": "GHOST_INJECT"})
                self.assertEqual(
                    (code, err),
                    (entry.EXIT_REFUSED, f"refused: field-environment\nsettings: {name}\n"),
                )
                self.assertNotIn("GHOST_INJECT", err)

    def test_a_second_bad_address_is_refused_though_the_first_is_exact(self) -> None:
        # Guard: every address is checked, not only the first one the request sends.
        env = {**self.env, **WIDGET_ADDRESSES, "comments__url": f"{SITE_ADDRESS}/x/comments.js"}
        code, _out, err = self.host.stack(**stack_parameters(environment=env))
        self.assertEqual(
            (code, err),
            (entry.EXIT_REFUSED, "refused: field-environment\nsettings: comments__url\n"),
        )

    def test_an_address_with_a_suffix_is_refused(self) -> None:
        # Guard: the match is the whole address; a suffix after an exact file name is refused.
        suffixed = WIDGET_ADDRESSES["portal__url"] + "x"
        code, _out, err = self.refused_for("portal__url", suffixed)
        self.assertEqual(
            (code, err),
            (entry.EXIT_REFUSED, "refused: field-environment\nsettings: portal__url\n"),
        )

    def test_an_address_in_other_case_is_refused(self) -> None:
        # Guard: the match is exact and case-sensitive.
        upper = f"{SITE_ADDRESS}/bl-assets/PORTAL.MIN.JS"
        code, _out, err = self.refused_for("portal__url", upper)
        self.assertEqual(
            (code, err),
            (entry.EXIT_REFUSED, "refused: field-environment\nsettings: portal__url\n"),
        )


class RestackKeepsInstalledTests(EntryTestCase):
    """A restack that omits a restackable name keeps the installed value: it never removes a pin,
    an address or a switch the site already runs."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")
        self.env = environment_of(stack_parameters())
        self.env["url"] = SITE_ADDRESS
        installed_with_names = {**self.env, **TEN_NEW_NAMES}
        self.assertEqual(
            self.host.stack(**stack_parameters(environment=installed_with_names))[0],
            entry.EXIT_DONE,
        )
        self.host.running.add(f"branchleft-compose@{SLUG}.service")
        self.compose = self.host.opt / SLUG / "compose.yml"

    def installed_env(self) -> dict[str, object]:
        return dict(
            jmap(json.loads(self.compose.read_text()), "services", "ghost-a", "environment")
        )

    def test_a_restack_omitting_the_new_names_keeps_the_installed_values(self) -> None:
        before = self.installed_env()
        code, _out, err = self.host.request(
            f"restack {SLUG}", stack_parameters(environment=dict(self.env))
        )
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        after = self.installed_env()
        for name in TEN_NEW_NAMES:
            with self.subTest(setting=name):
                self.assertIn(name, after)
                self.assertEqual(after[name], before[name])

    def test_a_restack_with_another_switch_value_is_refused_by_name(self) -> None:
        before = self.compose.read_bytes()
        env = {**self.env, "hostSettings__settingsOverrides__transistor": True}
        code, _out, err = self.host.request(
            f"restack {SLUG}", stack_parameters(environment=dict(env))
        )
        self.assertEqual(
            (code, err),
            (
                entry.EXIT_REFUSED,
                "refused: field-environment\n"
                "settings: hostSettings__settingsOverrides__transistor\n",
            ),
        )
        self.assertEqual(self.compose.read_bytes(), before)


class RestackJudgesMergedTests(EntryTestCase):
    """A restack judges the merged values by the same rules as a new request: a value the site
    already runs that those rules refuse stays refused, and a cap or the federation lock is removed
    only by an explicit `null`, never by omission."""

    CAP = "hostSettings__limits__members__max"
    LOCK = "hostSettings__limits__limitSocialWeb__disabled"

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("enable")
        self.env = environment_of(stack_parameters())
        self.env["url"] = SITE_ADDRESS
        self.env[self.CAP] = 50
        self.assertEqual(
            self.host.stack(**stack_parameters(environment=dict(self.env)))[0],
            entry.EXIT_DONE,
        )
        self.host.running.add(f"branchleft-compose@{SLUG}.service")
        self.compose = self.host.opt / SLUG / "compose.yml"

    def set_installed(self, name: str, value: object) -> None:
        """Write a value into the installed compose, as a site that predates the rules has."""
        document = json.loads(self.compose.read_text())
        jmap(document, "services", "ghost-a", "environment")[name] = value
        self.compose.write_text(json.dumps(document))

    def test_an_installed_switch_the_rules_refuse_is_refused_when_omitted(self) -> None:
        self.set_installed("hostSettings__settingsOverrides__firstpromoter", "true")
        before = self.compose.read_bytes()
        code, _out, err = self.host.request(
            f"restack {SLUG}", stack_parameters(environment=dict(self.env))
        )
        self.assertEqual(
            (code, err),
            (
                entry.EXIT_REFUSED,
                "refused: field-environment\n"
                "settings: hostSettings__settingsOverrides__firstpromoter\n",
            ),
        )
        self.assertEqual(self.compose.read_bytes(), before)

    def test_an_installed_foreign_widget_address_is_refused_when_omitted(self) -> None:
        self.set_installed("portal__url", "https://cdn.example.invalid/portal.min.js")
        before = self.compose.read_bytes()
        code, _out, err = self.host.request(
            f"restack {SLUG}", stack_parameters(environment=dict(self.env))
        )
        self.assertEqual(
            (code, err),
            (
                entry.EXIT_REFUSED,
                "refused: field-environment\nsettings: portal__url\n",
            ),
        )
        self.assertEqual(self.compose.read_bytes(), before)

    def test_an_explicit_null_removes_an_installed_cap(self) -> None:
        env = {**self.env, self.CAP: None}
        code, _out, err = self.host.request(f"restack {SLUG}", stack_parameters(environment=env))
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        after = jmap(json.loads(self.compose.read_text()), "services", "ghost-a", "environment")
        self.assertNotIn(self.CAP, after)

    def test_leaving_a_cap_out_keeps_it(self) -> None:
        env = {k: v for k, v in self.env.items() if k != self.CAP}
        code, _out, err = self.host.request(f"restack {SLUG}", stack_parameters(environment=env))
        self.assertEqual((code, err), (entry.EXIT_DONE, ""))
        after = jmap(json.loads(self.compose.read_text()), "services", "ghost-a", "environment")
        self.assertEqual(after[self.CAP], "50")

    def test_an_explicit_null_lifts_the_federation_lock_and_leaving_it_out_keeps_it(self) -> None:
        self.set_installed(self.LOCK, "true")
        without = {k: v for k, v in self.env.items() if k != self.LOCK}
        for env, kept in ((without, True), ({**without, self.LOCK: None}, False)):
            code, _out, err = self.host.request(
                f"restack {SLUG}", stack_parameters(environment=env)
            )
            self.assertEqual((code, err), (entry.EXIT_DONE, ""))
            after = jmap(json.loads(self.compose.read_text()), "services", "ghost-a", "environment")
            self.assertEqual(self.LOCK in after, kept)

    def test_null_on_any_other_name_is_refused_by_name(self) -> None:
        env = {**self.env, "hostSettings__settingsOverrides__transistor": None}
        before = self.compose.read_bytes()
        code, _out, err = self.host.request(f"restack {SLUG}", stack_parameters(environment=env))
        self.assertEqual(
            (code, err),
            (
                entry.EXIT_REFUSED,
                "refused: field-environment\n"
                "settings: hostSettings__settingsOverrides__transistor\n",
            ),
        )
        self.assertEqual(self.compose.read_bytes(), before)


class MailKeyStackTests(EntryTestCase):
    """The stack step registers the site's key with the spool, on standard input, first."""

    def setUp(self) -> None:
        super().setUp()
        self.host.get_to("secrets")
        self.compose = self.host.opt / SLUG / "compose.yml"

    def registered(self) -> list[tuple[list[str], bytes | None]]:
        return [c for c in self.host.spool_calls if "--sender-domain" in c[0]]

    def test_the_key_goes_on_standard_input_and_in_no_argument_message_or_log(self) -> None:
        self.host.spool_register = entry.Outcome(0, f"Registered {MAIL_KEY_VALUE}\n", "")
        code, out, err = self.host.stack()
        self.assertEqual(code, entry.EXIT_DONE, err)
        ((argv, stdin),) = self.registered()
        self.assertEqual(stdin, (MAIL_KEY_VALUE + "\n").encode())
        self.assertNotIn(MAIL_KEY_VALUE, " ".join(argv), "the key must not be an argument")
        self.assertIn("--key-stdin", argv)
        self.assertNotIn("--rotate", " ".join(argv))
        self.assertNotIn(MAIL_KEY_VALUE, out + err + "".join(self.host.log))
        self.assertNotIn(MAIL_KEY_VALUE, repr([c.argv for c in self.host.calls]))

    def test_a_spool_output_that_repeats_the_key_is_withheld_from_a_failure(self) -> None:
        self.host.spool_probe = entry.Outcome(2, "", "")
        self.host.spool_register = entry.Outcome(3, "", f"Refused: {MAIL_KEY_VALUE} was seen")
        code, out, err = self.host.stack()
        self.assertEqual(code, entry.EXIT_REFUSED)
        self.assertNotIn(MAIL_KEY_VALUE, err, "the withheld sentence, not the spool's text")
        self.assertEqual(err, "refused: mail-key-refused\n")

    def test_login_or_sender_not_the_site_name_is_refused_and_nothing_is_called(self) -> None:
        other = environment_of(stack_parameters())
        other["mail__options__auth__user"] = "other.sites.publicpress.co.uk"
        self.assert_refused(
            self.host.stack(**stack_parameters(environment=other)), "mail-key-refused"
        )
        self.assertEqual(self.registered(), [], "the spool must not be asked")

    def test_an_address_another_claimed_site_has_is_refused_and_nothing_is_called(self) -> None:
        # Guard: two sites' address, login and sender can agree and still be one other site's name.
        (self.host.entry / f"{OTHER}.json").write_text('{"uid": 30040, "port": 40040}')
        other = self.host.opt / OTHER
        other.mkdir()
        service = {"environment": {"url": SITE_URL}}
        (other / "compose.yml").write_text(json.dumps({"services": {"ghost-a": service}}))
        self.assertEqual(
            self.host.stack(),
            (entry.EXIT_REFUSED, "", "refused: mail-key-refused\naddress-taken\n"),
        )
        self.assertEqual(self.registered(), [], "the spool must not be asked")
        self.assertFalse(self.compose.exists(), "no compose file with another site's address")

    def test_an_old_image_is_named_and_register_is_never_called(self) -> None:
        self.host.spool_probe = entry.Outcome(1, "", "Usage: register <credential-domain> --sender")
        code, out, err = self.host.stack()
        self.assertEqual(
            (code, err), (entry.EXIT_FAILED, "failed: mail-key\nimage-lacks-key-stdin\n")
        )
        self.assertEqual(self.registered(), [], "an old image must never be asked to register")
        self.assertFalse(self.compose.exists(), "no compose file when the key is not registered")

    def test_a_spool_that_is_down_fails_then_the_next_run_registers_and_places_the_file(
        self,
    ) -> None:
        self.host.spool_probe = entry.Outcome(1, "", "Error: No such container")
        code, out, err = self.host.stack()
        self.assertEqual(code, entry.EXIT_FAILED, "a spool that is down must be tried again")
        self.assertFalse(self.compose.exists(), "no compose file until the key is registered")
        self.host.spool_probe = entry.Outcome(2, "", "")
        code, out, err = self.host.stack()
        self.assertEqual((code, out), (entry.EXIT_DONE, "compose.yml written\n"), err)
        self.assertTrue(self.compose.exists())

    def test_a_file_already_in_place_still_registers_the_key(self) -> None:
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        self.host.spool_calls.clear()
        code, out, err = self.host.stack()
        self.assertEqual((code, out), (entry.EXIT_DONE, "compose.yml already in place\n"), err)
        self.assertEqual(
            len(self.registered()), 1, "the key is registered on the in-place answer too"
        )

    def test_a_missing_mail_network_is_refused_before_anything_is_called(self) -> None:
        self.host.network_rc = 1
        self.assert_refused(self.host.stack(), "mail-network-missing")
        self.assertEqual(self.registered(), [], "the spool must not be asked")
        self.assertFalse(self.compose.exists(), "no compose file without the network")

    def test_the_mail_network_is_checked_by_name_and_made_by_nothing(self) -> None:
        self.assertEqual(self.host.stack()[0], entry.EXIT_DONE)
        inspected = [c.argv for c in self.host.calls if c.argv[1:3] == ["network", "inspect"]]
        self.assertEqual(len(inspected), 1)
        self.assertEqual(inspected[0][-1], "branchleft-mail-30000")
        self.assertFalse(
            [c for c in self.host.calls if c.argv[1:2] == ["network"] and "create" in c.argv],
            "tenant_entry must not make the spool's network",
        )

    def test_mail_off_calls_nothing_on_the_spool(self) -> None:
        code, out, err = self.host.stack(**stack_parameters(mail=False))
        self.assertEqual(code, entry.EXIT_DONE, err)
        self.assertEqual(self.host.spool_calls, [])

    def test_the_claim_refuses_the_site_after_the_last_mail_slot_before_anything_is_made(
        self,
    ) -> None:
        # Every uid from 30000 to 30063 taken (30008 is reserved already), then the claim is asked.
        for uid in range(entry.UID_MIN, entry.MAIL_SLOT_MAX + 1):
            self.host.claims[f"example-hand{uid}"] = uid
        self.host.claims.pop(SLUG, None)
        self.assert_refused(self.host.request(f"claim {OTHER}"), "no-free-uid")
        self.assertFalse((self.host.entry / f"{OTHER}.json").exists(), "no marker may be left")
        self.assertNotIn(OTHER, self.host.claims)


class MailSlotTests(unittest.TestCase):
    def test_the_claim_limit_is_the_spool_slot_networks_range(self) -> None:
        vars_text = (ROLES / "tenant_mail_spool" / "vars" / "main.yml").read_text(encoding="utf-8")
        ((first, after_last),) = re.findall(r"range\((\d+), (\d+)\) \| map\('string'\)", vars_text)
        self.assertEqual((int(first), int(after_last) - 1), (entry.UID_MIN, entry.MAIL_SLOT_MAX))

    def test_the_container_name_is_the_spool_role_container(self) -> None:
        vars_text = (ROLES / "tenant_mail_spool" / "vars" / "main.yml").read_text(encoding="utf-8")
        (name,) = re.findall(r"^tenant_mail_spool_container: (\S+)$", vars_text, re.MULTILINE)
        self.assertEqual(name, SPOOL_CONTAINER)
