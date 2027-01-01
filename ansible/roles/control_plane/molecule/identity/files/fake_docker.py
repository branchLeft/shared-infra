#!/usr/bin/python3
"""A stand-in for the docker command, for the role's identity scenario only.

It answers the one call the role makes in this scenario, the identity reconciler's one-off
container, the way the reconciler does: it reads the configuration and the service account's token
through the mounts it is given, prints one status line per object and writes the identifiers. It records every call as one JSON line, with the
state of what it mounted at the moment of the call, and never the token. It starts no container and
opens no network connection.

It answers the read-only check (`--check`, the configuration on stdin) with one line per
object, a line that quotes the token, and exit 3, and it says that the image is on the host. It also
answers restart, by recording the names it was given.

The mode file picks a behaviour: ok (created on the first run, unchanged after), drift (reports
drift on the portal application and exits 1, having written changed identifiers as the real
one does), fail (exits 1 with an error text that quotes the token), leak (ends clean but prints a
line that quotes the token), newids (ends clean, reports an update with a detail in brackets and
writes identifiers with another client identifier) or notenants (ends clean and writes identifiers
that name no tenant). The leak and the detail are what the role must keep out of its log.
"""

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

STATE = Path("/var/tmp/fake-docker")  # noqa: S108 - the test container's own scratch directory
LOG = STATE / "calls.jsonl"
MODE = STATE / "mode"
SEEN = STATE / "seen.json"
VALUE_FLAGS = frozenset(
    {
        "--label",
        "--network",
        "--pull",
        "--user",
        "--memory",
        "--cap-drop",
        "--security-opt",
        "-w",
        "--add-host",
    }
)
# What the reconciler writes as identifiers (never a secret) on a clean run, and on a drifted one.
TENANTS = {"demo-tenant": "org-demo"}
OUTPUTS = {
    "console": {"clientId": "id-console"},
    "portal": {"clientId": "id-portal"},
    "tenantOrgIds": TENANTS,
}
DRIFTED_OUTPUTS = {**OUTPUTS, "portal": {"clientId": "id-DRIFTED"}}
NEW_OUTPUTS = {**OUTPUTS, "portal": {"clientId": "id-portal-new"}}
NO_TENANT_OUTPUTS = {**NEW_OUTPUTS, "tenantOrgIds": {}}
# What the reconciler prints in brackets after a line: a role list or a redirect address. The role
# must print none of it.
DETAIL = "(roles: DETAIL-ROLE-LIST)"


def mode() -> str:
    """Return the behaviour the scenario asked for, ok when it asked for none."""
    try:
        return MODE.read_text(encoding="utf-8").strip() or "ok"
    except OSError:
        return "ok"


def log(entry: dict[str, object]) -> None:
    """Append one call to the log."""
    STATE.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


def list_lines(path: Path | None) -> list[str] | None:
    """Return the lines of a mounted account list, or None when the call mounts none."""
    if path is None or not path.is_file():
        return None
    return path.read_text(encoding="utf-8").splitlines()


def snapshot(path: str) -> dict[str, object]:
    """Describe a mounted host path as it is when the call is made."""
    try:
        info = os.lstat(path)
    except OSError:
        return {"exists": False}
    return {
        "exists": True,
        "mode": f"{info.st_mode & 0o7777:04o}",
        "uid": info.st_uid,
        "gid": info.st_gid,
    }


def parse_run(args: list[str]) -> tuple[dict[str, tuple[str, bool]], dict[str, str], list[str]]:
    """Split a run call into its mounts, its environment and the command it runs."""
    mounts: dict[str, tuple[str, bool]] = {}
    env: dict[str, str] = {}
    index = 0
    while index < len(args):
        item = args[index]
        if "@sha256:" in item:
            return mounts, env, args[index + 1 :]
        if item == "-v":
            parts = args[index + 1].split(":")
            mounts[parts[1]] = (parts[0], parts[2:] == ["ro"])
            index += 1
        elif item == "-e":
            name, _, value = args[index + 1].partition("=")
            env[name] = value
            index += 1
        elif item in VALUE_FLAGS:
            index += 1
        index += 1
    return mounts, env, []


def host_path(mounts: dict[str, tuple[str, bool]], container_path: str) -> Path | None:
    """Return the host path of a path inside the container, through the mounts, or None."""
    for container, (host, _) in mounts.items():
        if container_path == container:
            return Path(host)
        if container_path.startswith(container.rstrip("/") + "/"):
            return Path(host) / container_path[len(container.rstrip("/")) + 1 :]
    return None


def seen() -> set[str]:
    """Return the objects an earlier run created."""
    try:
        return set(json.loads(SEEN.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return set()


def objects(config: dict[str, object]) -> list[tuple[str, str]]:
    """Return the kind and name of every object the configuration declares."""
    found = [
        ("organisation", "owner"),
        ("project", "portal"),
        ("role", "tenant"),
        ("application", "console"),
        ("application", "portal"),
        ("application", "frontdoor"),
    ]
    tenants = config.get("tenants")
    if isinstance(tenants, list):
        found += [("organisation", f"tenant-{t['slug']}") for t in tenants]
    return found


def run(args: list[str]) -> int:
    """Answer the reconciler's one-off container and record the call."""
    mounts, env, command = parse_run(args)
    STATE.mkdir(parents=True, exist_ok=True)
    token_host = host_path(mounts, "/state/reconciler.pat")
    work = host_path(mounts, "/work")
    frontdoor_host = host_path(mounts, "/state/frontdoor-accounts.txt")
    config_host = host_path(mounts, "/config/config.json")
    entry: dict[str, object] = {
        "argv": ["docker", "run", *args],
        "env_names": sorted(env),
        "docker_config": os.environ.get("DOCKER_CONFIG", ""),
        "token_mount": snapshot(str(token_host)) if token_host else {"exists": False},
        "token_read_only": mounts.get("/state/reconciler.pat", ("", False))[1],
        "work_mount": snapshot(str(work)) if work else {"exists": False},
        # The front-door account list, when the call mounts one: its mount, whether read-only, and
        # the lines the reconciler would read (an example address in this scenario).
        "frontdoor_mount": snapshot(str(frontdoor_host)) if frontdoor_host else {"exists": False},
        "frontdoor_read_only": mounts.get("/state/frontdoor-accounts.txt", ("", False))[1],
        "frontdoor_accounts": list_lines(frontdoor_host),
    }
    if command == ["node", "dist/cli.js", "--check", "/dev/stdin"] and token_host is not None:
        return check(entry, token_host)
    if command[:1] != ["node"] or work is None or token_host is None or config_host is None:
        entry["refused"] = "not the reconciler's call"
        log(entry)
        print("unexpected docker call", file=sys.stderr)
        return 125
    # The real program reads the token from the file the variable names, and nowhere else.
    token = token_host.read_text(encoding="utf-8").strip() if token_host.is_file() else ""
    config_text = config_host.read_text(encoding="utf-8")
    entry["config"] = config_text
    config = json.loads(config_text)
    current = mode()
    entry["mode"] = current
    done = seen()
    printed: list[str] = []
    for kind, name in objects(config):
        status = "unchanged" if f"{kind} {name}" in done else "created"
        suffix = ""
        if current == "drift" and name == "portal" and kind == "application":
            status = "drift"
            suffix = f" {DETAIL}"
        if current in ("newids", "notenants") and name == "portal" and kind == "application":
            status = "updated"
            suffix = f" {DETAIL}"
        printed.append(f"{status.ljust(9)} {kind} {name}{suffix}")
    entry["printed"] = printed
    log(entry)
    if current == "fail":
        print(f"request failed: 500 for Authorization: Bearer {token}", file=sys.stderr)
        return 1
    for line in printed:
        print(line)
    if current == "leak":
        print(f"debug: token={token}")
    drifted = current == "drift"
    outputs = {
        "drift": DRIFTED_OUTPUTS,
        "newids": NEW_OUTPUTS,
        "notenants": NO_TENANT_OUTPUTS,
    }.get(current, OUTPUTS)
    (work / "outputs.json").write_text(json.dumps(outputs, indent=2) + "\n", encoding="utf-8")
    if not drifted:
        SEEN.write_text(json.dumps([f"{k} {n}" for k, n in objects(config)]), encoding="utf-8")
    return 1 if drifted else 0


def check(entry: dict[str, object], token_host: Path) -> int:
    """Answer the read-only check: every object is still to create, and nothing is written."""
    config = json.loads(sys.stdin.read())
    found = objects(config)
    log({**entry, "check": "run", "config": json.dumps(config)})
    for kind, name in found:
        print(f"would-create {kind} {name}")
    print(f"debug: token={token_host.read_text(encoding='utf-8').strip()}")
    print(f"summary 0 as-wanted, {len(found)} would-create, 0 differs")
    return 3


RESTART_FAIL = STATE / "restart_fail"
STARTED_FILE = STATE / "started.json"
# docker's own reading of a container that was never started, before this scenario's first start.
NEVER_STARTED = "2000-01-01T00:00:00.000000000Z"


def now_started() -> str:
    """Return a start time as docker prints it: UTC, RFC 3339 with nanoseconds."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"


def load_started() -> dict[str, str]:
    """Return the start time the stand-in keeps for each container."""
    try:
        return dict(json.loads(STARTED_FILE.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return {}


STARTED: dict[str, str] = load_started()


def inspect(args: list[str]) -> int:
    """Answer `inspect --format <StartedAt> <names>` with each container's start time, read only."""
    names = args[2:] if len(args) > 2 and args[0] == "--format" else args
    if not names:
        print("unexpected docker call", file=sys.stderr)
        return 125
    for name in names:
        print(STARTED.get(name, NEVER_STARTED))
    return 0


def main(argv: list[str]) -> int:
    """Run the stand-in."""
    if argv[:2] == ["image", "inspect"]:
        log({"argv": ["docker", *argv], "check": "image"})
        return 0
    if argv[:1] == ["run"]:
        return run(argv[1:])
    if argv[:1] == ["inspect"]:
        return inspect(argv[1:])
    if argv[:1] == ["restart"]:
        log({"argv": ["docker", *argv], "restart": argv[1:]})
        if RESTART_FAIL.exists():
            print("restart failed: the stand-in is told to fail", file=sys.stderr)
            return 1
        started = now_started()
        for name in argv[1:]:
            STARTED[name] = started
        STARTED_FILE.write_text(json.dumps(STARTED), encoding="utf-8")
        return 0
    STATE.mkdir(parents=True, exist_ok=True)
    log({"argv": ["docker", *argv], "other": True})
    print("unexpected docker call", file=sys.stderr)
    return 125


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
