"""The slot wrapper's reset keeps an existing slot directory's owner, group and mode.

The broker runs `branchleft-slot <n> reset` on a failed reconcile and on a lease reset. The
reset path empties the slot directory and recreates it, through the wrapper's own
`RealSlotOps.remove_dir_contents` and `RealSlotOps.recreate_empty_dir`. This test runs those
two methods of the vendored wrapper on a real directory and asserts that the directory's
inode, group and mode survive, with its contents removed. The role declares the directory
root:broker 0770 (`_slot_dirs.yml`), so a reset must leave that in place for the broker to
keep writing its artefacts.

Sabotage: replace either method's body with a removal of the directory itself, and this test
fails on the mode and inode check.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Protocol

ROLE = Path(__file__).resolve().parent.parent.parent
PROVISION = ROLE / "files" / "ghost-platform" / "demo-host" / "provision"


class SlotOps(Protocol):
    def remove_dir_contents(self, path: str) -> None: ...

    def recreate_empty_dir(self, path: str) -> None: ...


def slot_ops() -> SlotOps:
    """The vendored wrapper's real ops, imported from its own provision directory."""
    sys.path.insert(0, str(PROVISION))
    try:
        import branchleft_slot  # type: ignore[import-not-found]
    finally:
        sys.path.remove(str(PROVISION))
    ops: SlotOps = branchleft_slot.RealSlotOps()
    return ops


class ResetKeepsSlotDirectoryTest(unittest.TestCase):
    def test_reset_keeps_an_existing_slot_directory_0770(self) -> None:
        ops = slot_ops()
        with tempfile.TemporaryDirectory() as base:
            slot = os.path.join(base, "demo-0")
            os.mkdir(slot)
            os.chmod(slot, 0o770)  # noqa: S103 -- the mode the role declares is the one under test
            Path(slot, "compose.yml").write_text("services: {}\n", encoding="utf-8")
            Path(slot, "image.env").write_text("X=1\n", encoding="utf-8")
            before = os.stat(slot)

            ops.remove_dir_contents(slot)
            ops.recreate_empty_dir(slot)

            after = os.stat(slot)
            self.assertEqual(after.st_ino, before.st_ino, "reset replaced the slot directory")
            self.assertEqual(
                stat.S_IMODE(after.st_mode), 0o770, "reset changed the slot directory mode"
            )
            self.assertEqual(after.st_gid, before.st_gid, "reset changed the slot directory group")
            self.assertEqual(after.st_uid, before.st_uid, "reset changed the slot directory owner")
            self.assertEqual(os.listdir(slot), [], "reset left files in the slot directory")


if __name__ == "__main__":
    unittest.main()
