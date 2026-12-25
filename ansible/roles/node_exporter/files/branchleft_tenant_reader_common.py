"""File handling shared by the tenant readers, installed beside them in /usr/local/sbin.

Reads never follow a link or block on a FIFO, and trust only a bounded regular file that one owner
alone can write. Writes are one atomic rename. A file is removed only when its first line is the
writing reader's own marker.
"""

from __future__ import annotations

import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path


class RefusedError(Exception):
    """A file a reader must not read into a gauge; the rule names the fault, never the content."""

    def __init__(self, rule: str) -> None:
        super().__init__(rule)
        self.rule = rule


def open_file_nofollow(path: str | Path, dir_fd: int | None = None) -> int:
    """Open a file to read, refusing to follow a link and never blocking on a FIFO."""
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)


def owned_by_only(status: os.stat_result, owner_uid: int) -> bool:
    """True when owner_uid owns the entry and no group or other user can write it."""
    return status.st_uid == owner_uid and status.st_mode & 0o022 == 0


def _refusal(what: str, rule: str) -> str:
    """Name the thing read and the rule it broke, for a RefusedError message."""
    return f"{what} {rule}"


def read_trusted(fd: int, owner_uid: int, max_bytes: int, what: str) -> bytes:
    """Read an open file, naming in any refusal which rule `what` broke.

    Raises:
        RefusedError: When the file breaks a rule.
    """
    status = os.fstat(fd)
    if not stat.S_ISREG(status.st_mode):
        raise RefusedError(_refusal(what, "is not a regular file"))
    if not owned_by_only(status, owner_uid):
        raise RefusedError(_refusal(what, "is not root's, or is writable by another user"))
    if status.st_nlink > 1:
        raise RefusedError(_refusal(what, "has more than one link"))
    too_large = f"{what} is larger than {max_bytes // 1024} KiB"
    if status.st_size > max_bytes:
        raise RefusedError(too_large)
    data = os.read(fd, max_bytes + 1)
    if len(data) > max_bytes:
        raise RefusedError(too_large)
    return data


@dataclass(frozen=True)
class Textfiles:
    """One reader's textfiles: a gauge per tenant, and a heartbeat with no tenant label."""

    marker: str
    suffix: str
    gauge: str
    gauge_help: str
    heartbeat_file: str
    heartbeat: str
    failed: str
    failed_help: str

    def write_gauge(self, output: Path, slug: str, value: int) -> None:
        sample = f'{self.gauge}{{tenant="{slug}"}} {value}'
        self._write(output, f"{slug}{self.suffix}", [(self.gauge, self.gauge_help, sample)])

    def finish(self, output: Path, written: set[str], now: float, failed: bool) -> list[str]:
        """Remove each gauge of ours not written this run, then write the heartbeat last."""
        removed: list[str] = []
        for path in sorted(output.iterdir()):
            if not path.name.endswith(self.suffix) or path.name[: -len(self.suffix)] in written:
                continue
            if self._is_ours(path):
                path.unlink()
                removed.append(path.name)
        ran = (self.heartbeat, "Unix time this reader last ran.", f"{self.heartbeat} {now:.3f}")
        judged = (self.failed, self.failed_help, f"{self.failed} {1 if failed else 0}")
        self._write(output, self.heartbeat_file, [ran, judged])
        return removed

    def _is_ours(self, path: Path) -> bool:
        """True only for a regular file whose first line is this marker."""
        try:
            fd = open_file_nofollow(path)
        except OSError:
            return False
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return False
            head = os.read(fd, len(self.marker) + 1)
        finally:
            os.close(fd)
        return head.split(b"\n", 1)[0] == self.marker.encode("ascii")

    def _write(self, directory: Path, name: str, samples: list[tuple[str, str, str]]) -> None:
        """Replace directory/name in one rename; the temporary name never ends in .prom."""
        lines = [self.marker]
        for metric, help_text, sample in samples:
            lines += [f"# HELP {metric} {help_text}", f"# TYPE {metric} gauge", sample]
        stem = name[: -len(".prom")]
        handle_fd, temporary = tempfile.mkstemp(dir=directory, prefix=f".{stem}.", suffix=".tmp")
        try:
            with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
                os.fchmod(handle.fileno(), 0o644)
                handle.write("\n".join(lines) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, directory / name)
        except BaseException:
            if os.path.lexists(temporary):
                os.unlink(temporary)
            raise
