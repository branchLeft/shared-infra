#!/usr/bin/env python3
"""Seal one value to ops1's age key, for the owner to commit under the host_age_identity role.

The owner runs it with one line on a card:

    python3 ansible/tools/seal_host_value.py NAME ACCESS

The value is read from the terminal, raw, up to end of input (Ctrl-D): every byte is kept, newlines
included, and nothing is echoed. The recipient is not typed or pasted: the program reads the public
key from the newest successful `host-age-key` look of ops1 on main (the host-look workflow's run log),
shows that run's link and the key's fingerprint, and stops unless there is exactly one well-formed
key in it. The sealed file is written into the role's `files/sealed/ops1/`, and never over an existing
file. The program prints the byte count and the fingerprint, never the value.

Access is a closed list: `root` (root 0600) or `provisioning-controller` (root, that group, 0640, the
one group read the controller's account needs). The role refuses any other pair.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
SEALED_DIR: Final = REPO_ROOT / "ansible" / "roles" / "host_age_identity" / "files" / "sealed" / "ops1"
HOST: Final = "ops1"
WORKFLOW: Final = "host-look.yml"
LOOK_CHECK_LINE: Final = "host_age_public_key: "
NAME_PATTERN: Final = re.compile(r"[a-z][a-z0-9-]{0,62}")
KEY_PATTERN: Final = re.compile(r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}")
# The closed list of who may read a sealed value: owner, group, mode.
ACCESS: Final[dict[str, tuple[str, str, str]]] = {
    "root": ("root", "root", "0600"),
    "provisioning-controller": ("root", "provisioning-controller", "0640"),
}


class Refusal(Exception):
    """A reason to stop, printed as the message; nothing is written."""


def check_name(name: str) -> str:
    """Return the name when it is a plain lowercase word, else refuse."""
    if NAME_PATTERN.fullmatch(name) is None:
        raise Refusal(f"name {name!r} must match [a-z][a-z0-9-]{{0,62}}")
    return name


def check_access(access: str) -> tuple[str, str, str]:
    """Return the owner, group and mode for a closed access word, else refuse."""
    if access not in ACCESS:
        raise Refusal(f"access {access!r} is not one of {sorted(ACCESS)}")
    return ACCESS[access]


def keys_in_log(log: str) -> list[str]:
    """Every well-formed host-age public key the look printed with status ok, in the log."""
    keys: list[str] = []
    ok = False
    for line in log.splitlines():
        if line.startswith("host_age_public_status: "):
            ok = line.removeprefix("host_age_public_status: ").strip() == "ok"
        elif ok and line.startswith(LOOK_CHECK_LINE):
            candidate = line.removeprefix(LOOK_CHECK_LINE).strip()
            if KEY_PATTERN.fullmatch(candidate):
                keys.append(candidate)
    return keys


def fingerprint(key: str) -> str:
    """A short, stable fingerprint of a public key, for the owner to compare."""
    return hashlib.sha256(key.encode("ascii")).hexdigest()[:16]


def newest_look(runs_json: str, fetch_log: Callable[[int], str]) -> tuple[str, str]:
    """Return (run url, key) from the newest successful main look that holds exactly one key.

    Raises:
        Refusal: when no run holds exactly one well-formed key.
    """
    runs = json.loads(runs_json)
    for run in runs:
        keys = keys_in_log(fetch_log(int(run["databaseId"])))
        if len(keys) == 1:
            return str(run["url"]), keys[0]
        if len(keys) > 1:
            raise Refusal(f"run {run['url']} holds {len(keys)} keys; refusing to choose")
    raise Refusal("no successful host-age-key look of ops1 on main holds one well-formed key")


def gh(args: Sequence[str]) -> str:
    """Run gh and return its standard output."""
    done = subprocess.run(["gh", *args], check=True, capture_output=True, text=True)
    return done.stdout


def fetch_runs() -> str:
    """The newest successful host-look runs on main, as gh lists them."""
    return gh(
        [
            "run", "list", "--workflow", WORKFLOW, "--branch", "main", "--status", "success",
            "--limit", "20", "--json", "databaseId,url",
        ]
    )


def fetch_log(run_id: int) -> str:
    """The job log of one look run, as gh prints it."""
    return gh(["run", "view", str(run_id), "--log"])


def seal(value: bytes, recipient: str, out: Path) -> None:
    """Encrypt the bytes to the recipient into `out`, which must not exist."""
    subprocess.run(
        ["age", "-r", recipient, "-o", str(out)], input=value, check=True, capture_output=True
    )


def run(
    name: str,
    access: str,
    value: bytes,
    runs_json: Callable[[], str] = fetch_runs,
    log_of: Callable[[int], str] = fetch_log,
    sealed_dir: Path = SEALED_DIR,
) -> str:
    """Seal the value and return the message the owner sees. Raises Refusal before writing anything."""
    check_name(name)
    check_access(access)
    if not value:
        raise Refusal("the value is empty; nothing was written and an old value is kept")
    out = sealed_dir / f"{name}.age"
    if out.exists():
        raise Refusal(f"{out.name} already exists; nothing was written, the old value is kept")
    url, key = newest_look(runs_json(), log_of)
    sealed_dir.mkdir(parents=True, exist_ok=True)
    seal(value, key, out)
    owner, group, mode = check_access(access)
    return (
        f"run: {url}\n"
        f"key fingerprint: {fingerprint(key)}\n"
        f"sealed {len(value)} bytes for {HOST} as {name} ({owner}:{group} {mode}) "
        f"to {out}\n"
        "commit that file and add its entry to host_age_identity_sealed."
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Read the value from the terminal and seal it. Return the exit status."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("name")
    parser.add_argument("access", choices=sorted(ACCESS))
    args = parser.parse_args(argv)
    try:
        sys.stderr.write("Type the value, then Ctrl-D on a new line (nothing is echoed):\n")
        value = sys.stdin.buffer.read()
        print(run(args.name, args.access, value))
    except Refusal as refusal:
        print(f"REFUSED: {refusal}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as error:
        print(f"REFUSED: a tool failed ({error.args[0][0]}); nothing was written", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
