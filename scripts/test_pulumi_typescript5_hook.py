#!/usr/bin/env python3
"""Guard the TypeScript that @pulumi/pulumi compiles with, from the lockfiles.

hetzner/ and mail/ run on TypeScript 7, which ts-node (bundled in
@pulumi/pulumi) cannot drive. pulumi-typescript5.pnpmfile.ts gives
@pulumi/pulumi its own TypeScript 5.9.3, named by `pnpmfile:` in each project's
pnpm-workspace.yaml and recorded in its pnpm-lock.yaml. This test reads those
files, so it needs no node_modules and runs wherever the repository does.
See test_pulumi_typescript5_hook.md.
"""

import pathlib
import re
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROJECTS = ("hetzner", "mail")
HOOK = "pulumi-typescript5.pnpmfile.ts"
PULUMI_SNAPSHOT = re.compile(r"^@pulumi/pulumi@")


def load(project, name):
    return yaml.safe_load((ROOT / project / name).read_text(encoding="utf-8"))


class PulumiTypeScriptHook(unittest.TestCase):
    def test_hook_file_exists(self):
        self.assertTrue((ROOT / HOOK).is_file(), HOOK)

    def test_each_project_names_the_hook(self):
        for project in PROJECTS:
            with self.subTest(project=project):
                workspace = load(project, "pnpm-workspace.yaml")
                self.assertEqual(workspace.get("pnpmfile"), f"../{HOOK}")

    def test_lockfile_records_the_hook(self):
        for project in PROJECTS:
            with self.subTest(project=project):
                lock = load(project, "pnpm-lock.yaml")
                self.assertTrue("pnpmfileChecksum" in lock, "no pnpmfileChecksum in the lockfile")

    def test_pulumi_depends_on_typescript_5_not_7(self):
        for project in PROJECTS:
            with self.subTest(project=project):
                lock = load(project, "pnpm-lock.yaml")
                snapshots = [
                    snapshot
                    for key, snapshot in lock["snapshots"].items()
                    if PULUMI_SNAPSHOT.match(key)
                ]
                self.assertTrue(snapshots, "no @pulumi/pulumi snapshot in the lockfile")
                for snapshot in snapshots:
                    self.assertEqual(snapshot["dependencies"].get("typescript"), "5.9.3")
                    self.assertNotIn("typescript", snapshot.get("optionalDependencies", {}))

    def test_project_keeps_typescript_7_for_tsc(self):
        for project in PROJECTS:
            with self.subTest(project=project):
                importer = load(project, "pnpm-lock.yaml")["importers"]["."]
                version = importer["devDependencies"]["typescript"]["version"]
                self.assertTrue(version.startswith("7."), version)


if __name__ == "__main__":
    unittest.main()
