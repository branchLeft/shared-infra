"""Whole link for demo1's mail collection on ops1: the owner's demo1 values give the collector one spool path.

Starts at ops1's owner values (spool_paths_hosts, spool_paths_alias_block, mail_collector_hosts), passes
through the planning module the spool_paths role runs, and asserts the path it holds: one path, to demo1,
on the alias the collector's descriptor names. The collector's sending server (mail_collector_smtp_host)
is not asserted here: the fix leaves it empty by design, so it is outside this link.

Runs on scratch directories only; touches no host.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from check_enrolment import ROOT

import yaml  # type: ignore[import-untyped]

ROLE = ROOT / "ansible" / "roles" / "spool_paths"
MARKER = "# Written by the spool_paths role. Change the role inputs, not this file."
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake"

_spec = importlib.util.spec_from_file_location("spool_paths_plan", ROLE / "library" / "spool_paths_plan.py")
assert _spec is not None and _spec.loader is not None
plan_module = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("spool_paths_plan", plan_module)
_spec.loader.exec_module(plan_module)


def _load(path: Path) -> dict[str, object]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {}


class Demo1CollectLink(unittest.TestCase):
    def setUp(self) -> None:
        self.ops1 = _load(ROOT / "ansible" / "owner_vars" / "ops1.yml")
        self.reserved = _load(ROLE / "vars" / "main.yml")["spool_paths_reserved_blocks"]
        self.home = Path(tempfile.mkdtemp(prefix="demo1-collect-link-"))
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        self.descriptors = self.home / "descriptors"
        self.config = self.home / "spool-paths"
        self.descriptors.mkdir()
        self.config.mkdir()

    def _collector_alias(self) -> str:
        rows = self.ops1.get("mail_collector_hosts")
        self.assertIsInstance(rows, list, "mail_collector_hosts must be set on ops1")
        demo1 = [r for r in rows if isinstance(r, dict) and r.get("slug") == "demo1"]
        self.assertEqual(len(demo1), 1, "mail_collector_hosts needs exactly one demo1 row")
        return str(demo1[0]["app_host_ip"])

    def _write_demo1_descriptor(self, alias: str) -> None:
        document = {"slug": "demo1", "kind": "demo", "appHostIp": alias, "expiresAt": None}
        (self.descriptors / "demo1.json").write_text(json.dumps(document), encoding="utf-8")

    def test_demo1_owner_values_give_the_collector_one_spool_path(self) -> None:
        alias = self._collector_alias()
        self._write_demo1_descriptor(alias)
        result = plan_module.plan(
            self.ops1.get("spool_paths_hosts", []),
            str(self.ops1.get("spool_paths_alias_block", "")),
            self.reserved,
            str(self.descriptors),
            str(self.config),
            MARKER,
        )
        paths = result["paths"]
        self.assertEqual([p["slug"] for p in paths], ["demo1"], "exactly one path, to demo1")
        self.assertEqual(paths[0]["alias"], alias, "the path binds the collector's alias")
        self.assertEqual(paths[0]["spool_port"], 8095)


if __name__ == "__main__":
    unittest.main()
