"""The broker unit's sandbox lets the sudo-elevated slot wrapper do its writes, and no more.

The unit runs the broker under ProtectSystem=strict. `sudo -n` keeps the unit's mount namespace,
so the slot wrapper, though it runs as root, can write only the paths the unit lists under
ReadWritePaths. On 30 Nov the wrapper's `start` failed with `[Errno 30] Read-only file system`
because its per-slot lock directory was not listed. These tests read the unit and the vendored
wrapper and hold: the sandbox stays strict, the two paths the wrapper writes outside the
other entries are listed exactly, no parent of them is, the lock directory is made as root's
before the unit's namespace is built, and the wrapper's own constants are the ones the unit
names.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
UNIT = ROLE / "files" / "branchleft-broker.service"
WRAPPER = (
    ROLE.parent
    / "demo1_build"
    / "files"
    / "ghost-platform"
    / "demo-host"
    / "provision"
    / "branchleft_slot.py"
)
LOCK_DIR = "/run/branchleft"
VOLUME_ROOT = "/var/lib/docker/volumes"
OCCUPANCY_DIR = "/var/lib/branchleft/demo-occupancy"
# The entries that were already there, and what each is for: see the unit's own comments.
EXPECTED_READ_WRITE = [
    "/opt/branchleft",
    "/etc/branchleft",
    "/var/lib/branchleft/broker-slots",
    LOCK_DIR,
    VOLUME_ROOT,
    OCCUPANCY_DIR,
]
# A parent of a listed path would make far more writable than the wrapper needs.
TOO_WIDE = [
    "/",
    "/run",
    "/var",
    "/var/lib",
    "/var/lib/docker",
    "/etc",
    "/usr",
    "/opt/branchleft/broker",
]


def unit_values(key: str) -> list[str]:
    """Return every value the unit sets for one key, in file order."""
    text = UNIT.read_text(encoding="utf-8")
    return re.findall(rf"^{key}=(.*)$", text, flags=re.MULTILINE)


def one(key: str) -> str:
    """Return the one value the unit sets for a key.

    Raises:
        AssertionError: the unit does not set the key exactly once.
    """
    values = unit_values(key)
    if len(values) != 1:
        message = f"the unit must set {key} exactly once, not {len(values)} times"
        raise AssertionError(message)
    return values[0].strip()


def wrapper_constant(name: str) -> str:
    """Return the string a module-level constant of the vendored wrapper is set to.

    Raises:
        LookupError: the wrapper has no such constant.
    """
    text = WRAPPER.read_text(encoding="utf-8")
    match = re.search(rf'^{name} = (?:Path\()?"([^"]+)"\)?$', text, flags=re.MULTILINE)
    if match is None:
        message = f"the wrapper has no constant {name}"
        raise LookupError(message)
    return match.group(1)


class Sandbox(unittest.TestCase):
    def test_the_whole_filesystem_stays_read_only_except_what_is_listed(self) -> None:
        self.assertEqual("strict", one("ProtectSystem"))

    def test_the_writable_paths_are_exactly_the_expected_set(self) -> None:
        self.assertEqual(EXPECTED_READ_WRITE, one("ReadWritePaths").split())

    def test_no_writable_path_is_a_parent_of_the_lock_or_the_volumes(self) -> None:
        listed = one("ReadWritePaths").split()
        for wide in TOO_WIDE:
            with self.subTest(path=wide):
                self.assertNotIn(wide, listed)

    def test_a_listed_path_is_absolute_and_has_no_missing_path_mark(self) -> None:
        # A leading "-" would let the unit start without the lock directory and fail only
        # when the wrapper runs; the unit must refuse to start instead.
        for path in one("ReadWritePaths").split():
            with self.subTest(path=path):
                self.assertTrue(path.startswith("/"))

    def test_the_verify_key_env_file_and_release_stay_read_only(self) -> None:
        read_only = one("ReadOnlyPaths").split()
        for path in (
            "/etc/branchleft/broker.env",
            "/etc/branchleft/broker-verify-key.bin",
            "/opt/branchleft/broker",
        ):
            with self.subTest(path=path):
                self.assertIn(path, read_only)


class LockDirectory(unittest.TestCase):
    def test_the_lock_directory_is_made_by_tmpfiles_not_by_the_unit(self) -> None:
        # ReadWritePaths needs the directory before the namespace is built, so the unit cannot
        # create it with ExecStartPre (226/NAMESPACE). tmpfiles makes it, at boot and when the
        # role runs; the contract tests hold the tmpfiles file and its order.
        self.assertEqual([], unit_values("ExecStartPre"))
        self.assertIn("systemd-tmpfiles-setup.service", " ".join(unit_values("After")).split())

    def test_the_lock_directory_is_not_owned_by_the_broker(self) -> None:
        # The wrapper opens a lock file in it for writing, as root. A directory the broker owned
        # would let the broker plant a link there. RuntimeDirectory= would make it the unit
        # user's, so it must not be used for it.
        self.assertEqual([], unit_values("RuntimeDirectory"))
        self.assertEqual("broker", one("User"))


class WrapperAgreement(unittest.TestCase):
    """The unit's paths are the wrapper's, read from the vendored file."""

    def test_the_lock_directory_is_the_wrappers(self) -> None:
        self.assertEqual(LOCK_DIR, wrapper_constant("LOCK_DIR"))
        self.assertIn(wrapper_constant("LOCK_DIR"), one("ReadWritePaths").split())

    def test_the_volume_root_is_the_wrappers(self) -> None:
        self.assertEqual(VOLUME_ROOT, wrapper_constant("DOCKER_VOLUME_ROOT"))
        self.assertIn(wrapper_constant("DOCKER_VOLUME_ROOT"), one("ReadWritePaths").split())

    def test_the_occupancy_directory_is_the_wrappers(self) -> None:
        self.assertEqual(OCCUPANCY_DIR, wrapper_constant("OCCUPANCY_DIR"))
        self.assertIn(wrapper_constant("OCCUPANCY_DIR"), one("ReadWritePaths").split())

    def test_the_other_paths_the_wrapper_writes_are_under_a_listed_path(self) -> None:
        listed = one("ReadWritePaths").split()
        for constant in ("ETC_DIR", "SLOT_DIR"):
            path = wrapper_constant(constant).split("{")[0].rstrip("/-")
            with self.subTest(constant=constant):
                self.assertTrue(
                    any(path == p or path.startswith(p + "/") for p in listed),
                    f"{constant} {path} is under no ReadWritePaths entry",
                )


if __name__ == "__main__":
    unittest.main()
