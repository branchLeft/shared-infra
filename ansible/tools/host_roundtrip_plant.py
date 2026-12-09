# ruff: noqa: TRY003, DOC501
"""Plant canaries INSIDE a round-trip container, and print what was planted.

Runs inside the container, fed on stdin by host_roundtrip.py the way the probe is, so nothing of it
stays behind. Standard library only. The one argument is a JSON list of operations (see
`OPERATIONS`); each makes one thing the comparison must name: a file, a directory, a unit, an
account, a package, or a Docker object. A path, a unit or an account that is already there is a
refusal, so a canary is never mistaken for state a role made. A Docker object is not refused here:
`docker import` and `docker volume create` of a name that exists succeed, so the harness reads the
capture taken before the canaries and refuses one whose name is already in it. The exceptions are
a tree that is a single file (a names-only tree that is a file), whose mode is flipped because its
name cannot be added to, and the operations of the second step (`rewrite`, `chmod`, `chown`,
`enable`, a package given a version, an object given `replace`), which change what the first step
made and refuse what is not there.

It prints one JSON object, `{"reports": [...]}`, one report for each operation whose canary name is
only known here (a names-only tree); on any failure it prints the reason on stderr and exits
non-zero, and the harness reads that as `not proven`.
"""

from __future__ import annotations

import io
import json
import os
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
# What a rewrite puts in a file: other bytes, the same size.
CONTENT_REWRITTEN: Final = CONTENT.upper()
MODE_FILE: Final = 0o644
MODE_FLIP: Final = 0o001
DOCKER_COMMAND: Final = "/hostrt-canary"
UNIT_DIRECTORY: Final = "/etc/systemd/system"
NAMES_ONLY_CHILD: Final = "hostrt-canary-names-only"
PACKAGE_VERSION: Final = "1"
PACKAGE_CONTROL: Final = (
    "Package: {name}\n"
    "Version: {version}\n"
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
    "rewrite": ("path",),
    "chmod": ("path", "mode"),
    "chown": ("path", "uid", "gid"),
    "enable": ("unit",),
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


def optional_text(operation: Mapping[str, object], key: str, default: str) -> str:
    """Return a field that must be a non-empty string when it is given, else `default`."""
    return text_field(operation, key) if key in operation else default


def string_list(
    operation: Mapping[str, object], key: str, default: Sequence[str] = ()
) -> list[str]:
    """Return a field that must be a list of strings, or `default` when it is not given."""
    value = operation.get(key, list(default))
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise PlantError(f"{operation.get('op')}: {key} is not a list of strings")
    return [str(item) for item in value]


def number_field(operation: Mapping[str, object], key: str) -> int:
    """Return a field that must be a whole number (not a flag)."""
    value = operation.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise PlantError(f"{operation.get('op')}: {key} is not a whole number")
    return value


def flag_field(operation: Mapping[str, object], key: str) -> bool:
    """Return a field that must be true or false, and is false when it is not given."""
    value = operation.get(key, False)
    if not isinstance(value, bool):
        raise PlantError(f"{operation.get('op')}: {key} is not true or false")
    return value


def empty_layer(content: str = CONTENT) -> bytes:
    """Return a tar archive of one small file: the only layer of the image a canary container
    is made from. It is imported, so nothing is pulled and no registry is asked. Other content
    makes another image."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        member = tarfile.TarInfo(DOCKER_COMMAND.lstrip("/"))
        member.size = len(content)
        member.mode = 0o755
        archive.addfile(member, io.BytesIO(content.encode("utf-8")))
    return buffer.getvalue()


class Planter:
    """Makes the canaries of one list of operations, below `root` for what is a file or a
    directory, and with `run` for everything else (accounts, units, packages and Docker)."""

    def __init__(
        self,
        root: Path = Path("/"),
        run: Run = execute,
        pause: Callable[[float], None] = time.sleep,
        chown: Callable[[Path, int, int], None] = os.chown,
    ) -> None:
        self.root = root
        self.run = run
        self.pause = pause
        self.chown = chown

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

    def existing_file(self, path: Path) -> Path:
        """Return a path that must be a regular file already here, or refuse."""
        if path.is_symlink() or not path.is_file():
            raise PlantError(f"{path.name} is not a file to change")
        return path

    def rewrite(self, path: Path) -> None:
        """Put other bytes of the same size in a file the first step made."""
        target = self.existing_file(path)
        if len(target.read_bytes()) != len(CONTENT_REWRITTEN.encode("utf-8")):
            raise PlantError(f"{target.name} is not the file that was planted")
        target.write_text(CONTENT_REWRITTEN, encoding="utf-8")

    def package(self, name: str, version: str = PACKAGE_VERSION) -> None:
        """Build a package of nothing with dpkg-deb and install it; at a higher version than the
        one installed, this upgrades it."""
        with tempfile.TemporaryDirectory(prefix="hostrt-canary-") as work:
            control = Path(work) / "pkg" / "DEBIAN"
            control.mkdir(parents=True)
            (control / "control").write_text(
                PACKAGE_CONTROL.format(name=name, version=version), encoding="utf-8"
            )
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
            self.package(
                text_field(operation, "name"), optional_text(operation, "version", PACKAGE_VERSION)
            )
        elif kind.startswith("docker_"):
            self.docker_object(kind, operation)
        elif kind == "volume_file":
            self.volume_file(text_field(operation, "volume"), text_field(operation, "name"))
        else:
            self.change(kind, operation)
        return report

    def change(self, kind: str, operation: Mapping[str, object]) -> None:
        """Make one change of the second step, to what the first step made."""
        if kind == "enable":
            self.run(["systemctl", "enable", text_field(operation, "unit")], None)
            return
        path = self.real(text_field(operation, "path"))
        if kind == "rewrite":
            self.rewrite(path)
        elif kind == "chmod":
            try:
                mode = int(text_field(operation, "mode"), 8)
            except ValueError as error:
                raise PlantError(
                    f"chmod: {operation.get('mode')!r} is not an octal mode"
                ) from error
            self.existing_file(path).chmod(mode)
        else:
            self.chown(
                self.existing_file(path),
                number_field(operation, "uid"),
                number_field(operation, "gid"),
            )

    def docker_object(self, kind: str, operation: Mapping[str, object]) -> None:
        """Make a Docker object. With `replace`, an object of that name is removed first, so a
        change of what Docker cannot edit (a container's configuration, a network's options, a
        volume's labels) is made by making it again; the image of a tag is imported again."""
        name = text_field(operation, "tag" if kind == "docker_image" else "name")
        replace = flag_field(operation, "replace")
        labels = [arg for label in string_list(operation, "labels") for arg in ("--label", label)]
        if kind == "docker_image":
            layer = empty_layer(optional_text(operation, "content", CONTENT))
            self.run(["docker", "import", "-", name], layer)
        elif kind == "docker_container":
            if replace:
                self.run(["docker", "rm", "--force", "--volumes", name], None)
            env = [arg for item in string_list(operation, "env") for arg in ("--env", item)]
            command = string_list(operation, "command", [DOCKER_COMMAND])
            image = text_field(operation, "image")
            self.run(["docker", "create", "--name", name, *labels, *env, image, *command], None)
        elif kind == "docker_volume":
            if replace:
                self.run(["docker", "volume", "rm", name], None)
            self.run(["docker", "volume", "create", *labels, name], None)
        elif kind == "docker_network":
            if replace:
                self.run(["docker", "network", "rm", name], None)
            options = [arg for item in string_list(operation, "options") for arg in ("--opt", item)]
            internal = ["--internal"] if flag_field(operation, "internal") else []
            self.run(["docker", "network", "create", *options, *internal, name], None)
        else:
            raise PlantError(f"unknown operation {kind!r}")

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
