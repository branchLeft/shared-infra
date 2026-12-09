# ruff: noqa: TRY003, DOC501
"""Plant canaries INSIDE a round-trip container, and print what was planted.

Runs inside the container, fed on stdin by host_roundtrip.py the way the probe is, so nothing of it
stays behind. Standard library only. The one argument is a JSON list of operations (see
`OPERATIONS`); each makes one thing the comparison must name: a file, a directory, a unit, an
account, a package, or a Docker object. Nothing that already exists is overwritten: a path, an
account or a Docker object that is already there is a refusal, so a canary is never mistaken for
state a role made. The one exception is a tree that is a single file (a names-only tree that is a
file), whose mode is flipped, because its name cannot be added to.

It prints one JSON object, `{"reports": [...]}`, one report for each operation whose canary name is
only known here (a names-only tree); on any failure it prints the reason on stderr and exits
non-zero, and the harness reads that as `not proven`.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Final

COMMAND_SECONDS: Final = 120
CONTENT: Final = "hostrt-canary\n"
MODE_FILE: Final = 0o644
MODE_FLIP: Final = 0o001
DOCKER_COMMAND: Final = "/hostrt-canary"
UNIT_DIRECTORY: Final = "/etc/systemd/system"
NAMES_ONLY_CHILD: Final = "hostrt-canary-names-only"
PACKAGE_CONTROL: Final = (
    "Package: {name}\n"
    "Version: 1\n"
    "Architecture: all\n"
    "Maintainer: hostrt-canary <nobody@localhost.invalid>\n"
    "Description: planted to prove a round trip would see a leftover package\n"
)
# dpkg does not wait for its lock; a daily job in the container may hold it for a moment.
DPKG_TRIES: Final = 6
DPKG_WAIT_SECONDS: Final = 5
# The operations, each with the fields it needs.
OPERATIONS: Final = {
    "file": ("path",),
    "dir": ("path",),
    "names_only": ("tree",),
    "group": ("name",),
    "user": ("name", "group"),
    "unit": ("name", "text"),
    "start": ("unit",),
    "package": ("name",),
    "docker_image": ("tag",),
    "docker_container": ("name", "image", "labels"),
    "docker_volume": ("name",),
    "docker_network": ("name",),
    "volume_file": ("volume", "name"),
}
EXPECT_LEFT: Final = "left"
EXPECT_CHANGED: Final = "changed"

Run = Callable[[Sequence[str], bytes | None], str]


class PlantError(Exception):
    """A canary could not be planted; the message says which and why."""


def execute(argv: Sequence[str], stdin: bytes | None = None) -> str:
    """Return stdout of a command; one that is absent, fails or hangs is an error."""
    try:
        done = subprocess.run(  # noqa: S603
            list(argv),
            input=stdin,
            capture_output=True,
            check=False,
            timeout=COMMAND_SECONDS,
        )
    except OSError as error:
        raise PlantError(f"{argv[0]} cannot run: {error}") from error
    except subprocess.TimeoutExpired as error:
        raise PlantError(f"{argv[0]} timed out after {COMMAND_SECONDS}s") from error
    if done.returncode != 0:
        tail = done.stderr.decode("utf-8", "replace")[-200:].strip()
        raise PlantError(f"{' '.join(argv[:3])} exited {done.returncode}: {tail}")
    return done.stdout.decode("utf-8", "replace")


def text_field(operation: Mapping[str, object], key: str) -> str:
    """Return a field that must be a non-empty string."""
    value = operation.get(key)
    if not isinstance(value, str) or not value:
        raise PlantError(f"{operation.get('op')}: {key} is not a non-empty string")
    return value


def string_list(operation: Mapping[str, object], key: str) -> list[str]:
    """Return a field that must be a list of strings."""
    value = operation.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise PlantError(f"{operation.get('op')}: {key} is not a list of strings")
    return [str(item) for item in value]


def empty_layer() -> bytes:
    """Return a tar archive of one small file: the only layer of the image a canary container
    is made from. It is imported, so nothing is pulled and no registry is asked."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        member = tarfile.TarInfo(DOCKER_COMMAND.lstrip("/"))
        member.size = len(CONTENT)
        member.mode = 0o755
        archive.addfile(member, io.BytesIO(CONTENT.encode("utf-8")))
    return buffer.getvalue()


class Planter:
    """Makes the canaries of one list of operations, below `root` for what is a file or a
    directory, and with `run` for everything else (accounts, units, packages and Docker)."""

    def __init__(
        self,
        root: Path = Path("/"),
        run: Run = execute,
        pause: Callable[[float], None] = time.sleep,
    ) -> None:
        self.root = root
        self.run = run
        self.pause = pause

    def real(self, path: str) -> Path:
        """Return where an absolute path is below the root."""
        if not path.startswith("/") or ".." in Path(path).parts:
            raise PlantError(f"{path!r} is not an absolute path without `..`")
        return self.root / path.lstrip("/")

    def make_file(self, path: Path) -> None:
        """Write a new file with the canary's content, or refuse when the path exists."""
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("x", encoding="utf-8") as handle:
                handle.write(CONTENT)
        except FileExistsError as error:
            raise PlantError(f"{path.name} already exists") from error
        path.chmod(MODE_FILE)

    def make_dir(self, path: Path) -> None:
        """Make a new directory, or refuse when the path exists."""
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            path.mkdir()
        except FileExistsError as error:
            raise PlantError(f"{path.name} already exists") from error

    def names_only(self, tree: str) -> dict[str, str]:
        """Plant what a names-only tree must still show: a new file inside it, or, for a tree that
        is itself one file, a flip of its mode. Return the canary's name and what it must read."""
        path = self.real(tree)
        if path.is_file() and not path.is_symlink():
            path.chmod(path.stat().st_mode & 0o7777 ^ MODE_FLIP)
            return {"tree": tree, "name": f"file:{tree}", "expect": EXPECT_CHANGED}
        self.make_file(path / NAMES_ONLY_CHILD)
        return {
            "tree": tree,
            "name": f"file:{tree}/{NAMES_ONLY_CHILD}",
            "expect": EXPECT_LEFT,
        }

    def package(self, name: str) -> None:
        """Build a package of nothing with dpkg-deb and install it."""
        with tempfile.TemporaryDirectory(prefix="hostrt-canary-") as work:
            control = Path(work) / "pkg" / "DEBIAN"
            control.mkdir(parents=True)
            (control / "control").write_text(PACKAGE_CONTROL.format(name=name), encoding="utf-8")
            built = Path(work) / f"{name}.deb"
            self.run(
                ["dpkg-deb", "--root-owner-group", "--build", str(control.parent), str(built)], None
            )
            for attempt in range(1, DPKG_TRIES + 1):
                try:
                    self.run(["dpkg", "--install", str(built)], None)
                except PlantError:
                    if attempt == DPKG_TRIES:
                        raise
                    self.pause(DPKG_WAIT_SECONDS)
                else:
                    return

    def volume_file(self, volume: str, name: str) -> None:
        """Write a file into a Docker volume, where the daemon keeps it."""
        mountpoint = self.run(
            ["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", volume], None
        ).strip()
        if not mountpoint.startswith("/"):
            raise PlantError(f"volume {volume} has no mountpoint")
        self.make_file(self.real(mountpoint) / name)

    def one(self, operation: Mapping[str, object]) -> dict[str, str] | None:
        """Make one canary; return a report when its name is only known here."""
        kind = operation.get("op")
        if not isinstance(kind, str) or kind not in OPERATIONS:
            raise PlantError(f"unknown operation {kind!r}")
        for key in OPERATIONS[kind]:
            if key not in operation:
                raise PlantError(f"{kind}: {key} is missing")
        report: dict[str, str] | None = None
        if kind == "file":
            self.make_file(self.real(text_field(operation, "path")))
        elif kind == "dir":
            self.make_dir(self.real(text_field(operation, "path")))
        elif kind == "names_only":
            report = self.names_only(text_field(operation, "tree"))
        elif kind == "group":
            self.run(["groupadd", "--system", text_field(operation, "name")], None)
        elif kind == "user":
            self.run(
                [
                    "useradd",
                    "--system",
                    "--no-create-home",
                    "--no-user-group",
                    "--gid",
                    text_field(operation, "group"),
                    "--shell",
                    "/usr/sbin/nologin",
                    text_field(operation, "name"),
                ],
                None,
            )
        elif kind == "unit":
            self.make_unit(text_field(operation, "name"), text_field(operation, "text"))
        elif kind == "start":
            self.run(["systemctl", "start", text_field(operation, "unit")], None)
        elif kind == "package":
            self.package(text_field(operation, "name"))
        elif kind == "docker_image":
            self.run(["docker", "import", "-", text_field(operation, "tag")], empty_layer())
        elif kind == "docker_container":
            labels = [
                arg for label in string_list(operation, "labels") for arg in ("--label", label)
            ]
            self.run(
                [
                    "docker",
                    "create",
                    "--name",
                    text_field(operation, "name"),
                    *labels,
                    text_field(operation, "image"),
                    DOCKER_COMMAND,
                ],
                None,
            )
        elif kind == "docker_volume":
            self.run(["docker", "volume", "create", text_field(operation, "name")], None)
        elif kind == "docker_network":
            self.run(["docker", "network", "create", text_field(operation, "name")], None)
        else:
            self.volume_file(text_field(operation, "volume"), text_field(operation, "name"))
        return report

    def make_unit(self, name: str, text: str) -> None:
        """Write a unit file and have systemd read it."""
        if "/" in name:
            raise PlantError(f"{name!r} is not a unit name")
        target = self.real(UNIT_DIRECTORY) / name
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with target.open("x", encoding="utf-8") as handle:
                handle.write(text)
        except FileExistsError as error:
            raise PlantError(f"{name} already exists") from error
        self.run(["systemctl", "daemon-reload"], None)

    def plant(self, operations: Sequence[object]) -> list[dict[str, str]]:
        """Make every canary in order; return the reports."""
        reports: list[dict[str, str]] = []
        for operation in operations:
            if not isinstance(operation, dict) or not all(isinstance(k, str) for k in operation):
                raise PlantError("an operation is not an object")
            report = self.one(operation)
            if report is not None:
                reports.append(report)
        return reports


def operations_argument(argv: Sequence[str]) -> list[object]:
    """Read the one argument: a JSON list of operations."""
    if len(argv) != 1:
        raise PlantError("one argument is needed: a JSON list of operations")
    operations: object = json.loads(argv[0])
    if not isinstance(operations, list):
        raise PlantError("the argument is not a list")
    return operations


def main(argv: Sequence[str]) -> int:
    """Plant what the one argument lists and print the reports, or the reason there are none."""
    try:
        reports = Planter().plant(operations_argument(argv))
    except (PlantError, ValueError, OSError) as error:
        sys.stderr.write(f"plant failed: {error}\n")
        return 3
    json.dump({"reports": reports}, sys.stdout, sort_keys=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
