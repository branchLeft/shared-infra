"""Every sealed value a host is listed for points at that host's own sealed file.

The entry list in owner_vars/<host>.yml is not the owner's, so a reviewer must be able to
see from the test alone that each entry can only name sealed/<host>/<name>.age.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
OWNER_VARS = ROOT / "ansible" / "owner_vars"


def sealed_entries(path: Path) -> list[dict[str, object]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries = data.get("host_age_identity_sealed") or []
    if not isinstance(entries, list):
        raise TypeError(path)
    return [entry for entry in entries if isinstance(entry, dict)]


def sealed_entry_violations(owner_vars: Path) -> list[str]:
    """One message per entry naming another host's file, or repeating a name on its host."""
    problems: list[str] = []
    for path in sorted(owner_vars.glob("*.yml")):
        host = path.stem
        names: list[object] = []
        for entry in sealed_entries(path):
            name = entry.get("name")
            names.append(name)
            if (
                not isinstance(name, str)
                or re.fullmatch(r"[a-z][a-z0-9-]{0,62}", name) is None
                or entry.get("src") != f"sealed/{host}/{name}.age"
            ):
                problems.append(f"{host}: entry {name!r} has src {entry.get('src')!r}")
        for name in sorted({n for n in names if names.count(n) > 1}, key=str):
            problems.append(f"{host}: name {name!r} is listed more than once")
    return problems


def write_owner_vars(directory: Path, host: str, entries: list[tuple[str, str]]) -> None:
    body = "host_age_identity_sealed:\n"
    for name, src in entries:
        body += f"  - name: {name}\n    src: {src}\n"
    (directory / f"{host}.yml").write_text(body, encoding="utf-8")


class SealedEntriesTest(unittest.TestCase):
    def test_every_listed_sealed_value_points_only_at_its_hosts_file(self) -> None:
        files = sorted(OWNER_VARS.glob("*.yml"))
        self.assertGreaterEqual(len(files), 5)
        seen = sum(len(sealed_entries(path)) for path in files)
        self.assertGreater(seen, 0)
        self.assertEqual([], sealed_entry_violations(OWNER_VARS))

    def test_correct_entries_are_green(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_owner_vars(directory, "ops1", [("ops-key", "sealed/ops1/ops-key.age")])
            write_owner_vars(directory, "edge1", [("edge-key", "sealed/edge1/edge-key.age")])
            self.assertEqual([], sealed_entry_violations(directory))

    def test_src_pointing_at_another_host_is_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_owner_vars(directory, "ops1", [("ops-key", "sealed/edge1/ops-key.age")])
            problems = sealed_entry_violations(directory)
            self.assertEqual(1, len(problems))
            self.assertIn("ops1", problems[0])

    def test_src_pointing_at_another_host_is_red_for_each_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_owner_vars(directory, "edge1", [("edge-key", "sealed/ops1/edge-key.age")])
            problems = sealed_entry_violations(directory)
            self.assertEqual(1, len(problems))
            self.assertIn("edge1", problems[0])

    def test_name_repeated_on_one_host_is_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_owner_vars(
                directory,
                "ops1",
                [("ops-key", "sealed/ops1/ops-key.age"), ("ops-key", "sealed/ops1/ops-key.age")],
            )
            problems = sealed_entry_violations(directory)
            self.assertEqual(1, len(problems))
            self.assertIn("more than once", problems[0])

    def test_name_with_path_parts_is_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_owner_vars(directory, "ops1", [("../edge1/x", "sealed/ops1/../edge1/x.age")])
            problems = sealed_entry_violations(directory)
            self.assertEqual(1, len(problems))
            self.assertIn("ops1", problems[0])

    def test_same_name_on_two_hosts_is_green(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            write_owner_vars(directory, "ops1", [("key", "sealed/ops1/key.age")])
            write_owner_vars(directory, "edge1", [("key", "sealed/edge1/key.age")])
            self.assertEqual([], sealed_entry_violations(directory))


if __name__ == "__main__":
    unittest.main()
