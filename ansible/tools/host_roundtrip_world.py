"""Whether the package world moved between the two containers of a round trip.

The returned container and the control container each install the older commit's packages when
they are applied, minutes apart, from a repository that is not ours. When the repository publishes a
release between the two, the control holds a newer package than the returned container did from its
first apply, and the comparison names that package and its files as a leftover of the release. It is
not one: the first apply of the older commit in the returned container (the first capture) already
had the package at the returned version, and the round trip left it exactly there.

`moved_world` is the whole decision, and a narrow one. Every difference must be explained:

* a package whose version differs between the two containers, and which the returned container
  holds at the version of its first capture, or
* a file of such a package (the control's `dpkg -L` of it), the package's own bookkeeping files in
  /var/lib/dpkg, or dpkg's `status` and `status-old`, which the returned container holds exactly as
  in its first capture.

Anything else, one difference unexplained, a package the round trip changed (the newer release
upgraded it and the return left it upgraded: the returned version is not the first capture's), a
package present on one side only, a package list that cannot be read: nothing is moved, and the
caller keeps the leftover. The result is never clean; the caller makes it `not proven`.

Standard library only; it reads two captures' values and names, never a container.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Final

PACKAGE_PREFIX: Final = "package:"
FILE_PREFIX: Final = "file:"
DPKG_STATUS: Final = ("/var/lib/dpkg/status", "/var/lib/dpkg/status-old")
DPKG_INFO: Final = PurePosixPath("/var/lib/dpkg/info")
# The files dpkg keeps for a package under info/: NAME.SUFFIX, or NAME:ARCH.SUFFIX when the package
# can be installed for several architectures. Only these suffixes: `python3.11.list` is no file of
# a package named `python3`.
INFO_SUFFIXES: Final = frozenset(
    {
        "conffiles",
        "config",
        "list",
        "md5sums",
        "postinst",
        "postrm",
        "preinst",
        "prerm",
        "shlibs",
        "symbols",
        "templates",
        "triggers",
    }
)
REASON: Final = "package world moved"
# A (name, returned value, control value) of one difference; a side that has no such name is None.
Pair = tuple[str, str | None, str | None]


@dataclass(frozen=True)
class Moved:
    """A package that has one version in the returned container and another in the control."""

    package: str
    returned: str
    control: str

    def line(self) -> str:
        """Render: the package and its two versions, nothing else."""
        return f"{self.package} {self.returned} (returned) / {self.control} (control)"


def moved_packages(first: Mapping[str, str], differences: Sequence[Pair]) -> list[Moved]:
    """Return each package on both sides with two versions that the returned container still holds
    at its first capture's version: the round trip did not change it, so the control did."""
    found: list[Moved] = []
    for name, returned, control in differences:
        if not name.startswith(PACKAGE_PREFIX) or returned is None or control is None:
            continue
        if first.get(name) == returned:
            found.append(Moved(name.removeprefix(PACKAGE_PREFIX), returned, control))
    return found


def bookkeeping(path: str, packages: Sequence[Moved]) -> bool:
    """Return True for dpkg's own record of the packages: its status files, and a package's files
    under info/."""
    if path in DPKG_STATUS:
        return True
    where = PurePosixPath(path)
    if where.parent != DPKG_INFO:
        return False
    for moved in packages:
        for stem in (moved.package, moved.package.rsplit(":", 1)[0]):
            if where.name.startswith(f"{stem}.") and (
                where.name.removeprefix(f"{stem}.") in INFO_SUFFIXES
            ):
                return True
    return False


def explained(
    first: Mapping[str, str],
    differences: Sequence[Pair],
    packages: Sequence[Moved],
    owned: frozenset[str],
) -> bool:
    """Return True when every difference is a moved package or a file of one that the returned
    container holds as it did after its first apply."""
    names = {PACKAGE_PREFIX + moved.package for moved in packages}
    for name, returned, control in differences:
        if name in names:
            continue
        if not name.startswith(FILE_PREFIX) or returned is None or control is None:
            return False
        if first.get(name) != returned:
            return False
        path = name.removeprefix(FILE_PREFIX)
        if path not in owned and not bookkeeping(path, packages):
            return False
    return True


def moved_world(
    first: Mapping[str, str],
    differences: Sequence[Pair],
    files_of: Callable[[Sequence[str]], frozenset[str] | None],
) -> list[Moved]:
    """Return the packages that explain every difference, or an empty list.

    `files_of` is asked once, with the moved packages (`name:arch`), for the files the control holds
    of them; it answers None when it cannot, and then nothing is moved.
    """
    packages = moved_packages(first, differences)
    if not packages:
        return []
    owned = files_of([moved.package for moved in packages])
    if owned is None or not explained(first, differences, packages, owned):
        return []
    return packages
