"""Every sealed value a host is listed for points at that host's own sealed file.

The entry list in owner_vars/<host>.yml is not the owner's, so a reviewer must be able to
see from the test alone that each entry can only name sealed/<host>/<name>.age.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
OWNER_VARS = ROOT / "ansible" / "owner_vars"


def sealed_entries(path: Path) -> list[dict[str, object]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = data.get("host_age_identity_sealed") or []
    if not isinstance(entries, list):
        raise AssertionError(f"{path.name}: host_age_identity_sealed is not a list")
    return [entry for entry in entries if isinstance(entry, dict)]


class SealedEntriesTest(unittest.TestCase):
    def test_every_listed_sealed_value_points_only_at_its_hosts_file(self) -> None:
        files = sorted(OWNER_VARS.glob("*.yml"))
        self.assertGreaterEqual(len(files), 5)
        seen = 0
        for path in files:
            host = path.stem
            names: list[object] = []
            for entry in sealed_entries(path):
                seen += 1
                name = entry.get("name")
                names.append(name)
                with self.subTest(host=host, name=name):
                    self.assertIsInstance(name, str)
                    self.assertEqual(f"sealed/{host}/{name}.age", entry.get("src"))
            with self.subTest(host=host, check="names are unique"):
                self.assertEqual(len(names), len(set(names)))
        self.assertGreater(seen, 0)


if __name__ == "__main__":
    unittest.main()
