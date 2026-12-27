"""The live Caddyfile that go-live places must be readable by the edge's Caddy (uid 65532).

go-live writes it through write_generated_file, which renames a mkstemp file into place: that file is
mode 0600, root-owned. The edge runs Caddy as uid 65532 with a bind mount of this file, so a 0600 live
file means permission denied and the edge never serves. These tests run the real go_live writer, so a
change that drops the explicit mode is red here before any host is touched.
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
sys.path.insert(0, str(PROVISION))

import demo_go_live  # noqa: E402

CADDYFILE = "# no slot routed\n"


def closed_status(_url: str, _slot: str) -> object:
    return {"notReal": [], "interim": []}


class LiveCaddyfileModeTest(unittest.TestCase):
    def install(self) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "candidate")
            dest = os.path.join(tmp, "live")
            Path(src).write_text(CADDYFILE, encoding="utf-8")
            demo_go_live.go_live(
                "http://broker.invalid",
                src,
                dest,
                fetch=closed_status,
                clock=lambda: True,
                own_trial=(),
            )
            self.assertEqual(Path(dest).read_text(encoding="utf-8"), CADDYFILE)
            return stat.S_IMODE(os.stat(dest).st_mode)

    def test_live_caddyfile_is_mode_0644_not_the_0600_of_a_temp_file(self) -> None:
        self.assertEqual(self.install(), 0o644)

    def test_live_caddyfile_is_not_0600(self) -> None:
        self.assertNotEqual(self.install(), 0o600)


if __name__ == "__main__":
    unittest.main()
