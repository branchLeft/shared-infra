"""The release-path rule accepts the pinned files one folder below dist/, and nothing deeper.

The role's first assert (tasks/_inputs.yml) counts the pins whose path matches
export_bundler_release_path_pattern and refuses the run when a pin does not match. A pin under
dist/FOLDER/NAME.js must therefore match, while a file two folders down, or a path that climbs
out of dist/, must not. Refs branchLeft/workspace#5847.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]

# The pinned files the bundler ships, as the release list names them (dist/containerExport/*).
PINNED_IN_FOLDER = (
    "dist/containerExport/probe.js",
    "dist/containerExport/bundle.js",
    "dist/containerExport/index.js",
    "dist/containerExport/entry.js",
)
ACCEPTED = ("package.json", "dist/cli.js", *PINNED_IN_FOLDER)
REFUSED = ("dist/a/b/c.js", "dist/../x.js", "dist/containerExport/nested/x.js")


def constants() -> dict[str, object]:
    loaded = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise AssertionError("vars/main.yml is not a mapping")
    return {str(key): value for key, value in loaded.items()}


class PinnedFolderRule(unittest.TestCase):
    def setUp(self) -> None:
        values = constants()
        pattern = values["export_bundler_release_path_pattern"]
        if not isinstance(pattern, str):
            raise AssertionError("export_bundler_release_path_pattern is not a string")
        self.pattern = pattern

    def test_the_pattern_accepts_the_pinned_files_in_a_folder(self) -> None:
        for path in ACCEPTED:
            with self.subTest(path=path):
                # Jinja's `match` test is re.match, so the rule is applied the same way here.
                self.assertIsNotNone(re.match(self.pattern, path), path)

    def test_the_pattern_refuses_a_file_two_folders_down_and_a_climb_out_of_dist(self) -> None:
        for path in REFUSED:
            with self.subTest(path=path):
                self.assertIsNone(re.match(self.pattern, path), path)

    def test_the_folder_list_and_its_host_paths_are_defined(self) -> None:
        values = constants()
        for name in ("export_bundler_dist_subdirs", "export_bundler_dist_subdir_paths"):
            with self.subTest(name=name):
                self.assertIn(name, values)


if __name__ == "__main__":
    unittest.main()
