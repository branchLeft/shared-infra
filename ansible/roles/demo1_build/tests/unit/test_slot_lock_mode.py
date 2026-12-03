"""The slot wrapper's per-slot lock file is 0600, whatever the umask and whatever mode it had.

The broker runs as another user inside the same mount namespace, so a world-readable lock file
would let it open the file and take flock on it, blocking start, stop and reset for the slot.
This test runs the vendored wrapper's `_acquire_slot_lock` against a temporary lock directory,
under a 022 umask (the usual default, which made the old `open(..., "w")` create 0644), first
for a new file and then for one left at 0644, and asserts the mode is 0600 both times.

Sabotage: restore `handle = open(_lock_path(slot), "w")` and this test fails on the mode check.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parent.parent.parent
PROVISION = ROLE / "files" / "ghost-platform" / "demo-host" / "provision"


def wrapper() -> object:
    """The vendored wrapper module, imported from its own provision directory."""
    sys.path.insert(0, str(PROVISION))
    try:
        import branchleft_slot  # type: ignore[import-not-found]
    finally:
        sys.path.remove(str(PROVISION))
    return branchleft_slot


class SlotLockModeTest(unittest.TestCase):
    def test_slot_lock_file_is_0600_under_a_022_umask(self) -> None:
        mod = wrapper()
        old_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as base:
                mod.LOCK_DIR = base  # type: ignore[attr-defined]
                lock_path = os.path.join(base, "branchleft-slot-0.lock")

                handle = mod._acquire_slot_lock("0")  # type: ignore[attr-defined]
                handle.close()
                self.assertEqual(0o600, stat.S_IMODE(os.stat(lock_path).st_mode))

                # A file left at 0644 by an earlier run is corrected, not kept.
                os.chmod(lock_path, 0o644)
                handle = mod._acquire_slot_lock("0")  # type: ignore[attr-defined]
                handle.close()
                self.assertEqual(0o600, stat.S_IMODE(os.stat(lock_path).st_mode))
        finally:
            os.umask(old_umask)


if __name__ == "__main__":
    unittest.main()
