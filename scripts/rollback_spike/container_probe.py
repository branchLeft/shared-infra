"""Print a JSON snapshot of one container: units, files, packages.

Runs inside the role-test container, fed on stdin by run_rollback_experiment.py, so nothing is left
behind in the container by the probe itself. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

# Trees the roles under test write to. Everything else on a Debian image is the image's own.
ROOTS = (
    "/etc",
    "/opt",
    "/usr/local",
    "/var/lib/branchleft",
    "/root",
    "/srv",
    "/home",
    "/var/lib/systemd",
)
# Written by Docker or systemd on every container start, or by Ansible itself: not role state.
SKIP_PREFIXES = (
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/machine-id",
    "/root/.ansible",
    "/root/.cache",
    "/var/lib/systemd/random-seed",
    "/var/lib/systemd/catalog",
    "/var/lib/systemd/timers",
    "/var/lib/systemd/linger",
)


def run(argv: list[str]) -> str:
    """Return stdout of a command, or an error marker line."""
    done = subprocess.run(argv, capture_output=True, text=True, check=False)
    return (
        done.stdout
        if done.returncode == 0
        else f"ERROR rc={done.returncode} {done.stderr.strip()}\n"
    )


def digest(path: str) -> str:
    """Return the sha256 of a regular file's bytes, or an error marker."""
    try:
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError as error:
        return f"unreadable:{error.errno}"


def entry(path: str) -> dict[str, object] | None:
    """Describe one path without following links."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        return {
            "type": "link",
            "target": os.readlink(path),
            "uid": info.st_uid,
            "gid": info.st_gid,
        }
    if stat.S_ISDIR(info.st_mode):
        return {
            "type": "dir",
            "mode": f"{mode:04o}",
            "uid": info.st_uid,
            "gid": info.st_gid,
        }
    if stat.S_ISREG(info.st_mode):
        return {
            "type": "file",
            "mode": f"{mode:04o}",
            "uid": info.st_uid,
            "gid": info.st_gid,
            "size": info.st_size,
            "sha256": digest(path),
        }
    return {"type": "other", "mode": f"{mode:04o}"}


def walk() -> dict[str, dict[str, object]]:
    """Return every path under the roots, skipping the noise."""
    found: dict[str, dict[str, object]] = {}
    for root in ROOTS:
        if not Path(root).exists():
            continue
        for current, dirs, files in os.walk(root, followlinks=False):
            for name in [*dirs, *files]:
                path = os.path.join(current, name)
                if path.startswith(SKIP_PREFIXES):
                    continue
                described = entry(path)
                if described is not None:
                    found[path] = described
    return found


def main() -> int:
    """Print the snapshot."""
    snapshot = {
        "files": walk(),
        "unit_files": sorted(
            run(
                ["systemctl", "list-unit-files", "--no-legend", "--no-pager"]
            ).splitlines()
        ),
        "units_loaded": sorted(
            " ".join(line.split()[:4])
            for line in run(
                ["systemctl", "list-units", "--all", "--no-legend", "--no-pager"]
            ).splitlines()
            if line.strip()
        ),
        "packages": sorted(
            run(["dpkg-query", "-W", "-f", "${Package} ${Version}\\n"]).splitlines()
        ),
        "passwd": sorted(Path("/etc/passwd").read_text(encoding="utf-8").splitlines()),
        "group": sorted(Path("/etc/group").read_text(encoding="utf-8").splitlines()),
    }
    json.dump(snapshot, sys.stdout, sort_keys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
