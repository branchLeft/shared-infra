"""A host that makes its own age identity compares the two key files by name, mode and owner.

The key is random, so two equal hosts hold different content and the round trip would read them
as different.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import host_roundtrip as rt
import yaml  # type: ignore[import-untyped]

OWNER_VARS = Path(__file__).resolve().parents[2] / "ansible" / "owner_vars"
KEY_FILES = {"/etc/branchleft/host-age/identity.txt", "/etc/branchleft/host-age.pub"}


def hosts_with_an_identity() -> list[str]:
    return [
        path.stem
        for path in sorted(OWNER_VARS.glob("*.yml"))
        if yaml.safe_load(path.read_text(encoding="utf-8")).get("host_age_identity_enabled") is True
    ]


class AgeIdentityScenarioTest(unittest.TestCase):
    def test_the_key_files_are_names_only_on_each_host_that_makes_them(self) -> None:
        hosts = hosts_with_an_identity()
        self.assertIn("ops1", hosts)
        for host in hosts:
            with self.subTest(host=host):
                listed = {path for path, _reason in rt.load_scenario(host).names_only_trees}
                self.assertEqual(KEY_FILES - listed, set())


if __name__ == "__main__":
    unittest.main()
