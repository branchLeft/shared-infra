"""The hop role's include in tenant_onboarding resolves the way a host runs the playbooks.

A host runs ansible-playbook from the checkout's ansible/ directory with an empty ansible.cfg and
no roles path (pull_trigger.py), so a bare role name is searched for under the playbook's own
directory, then in its parent: ansible/roles. The include names a playbook-relative path,
../roles/verdict_hop, which resolves from ansible/playbooks/ with no symlink. The repository's
check of playbooks/ refuses any link there. These tests run the include names as they are written
in hop.yml and _volumes.yml, through ansible-playbook in that layout, and fail if the name breaks.
Static tests cannot show this: the wiring test only reads YAML, and CI's harnesses set
ANSIBLE_ROLES_PATH.

A missing ansible-playbook is a failure, not a skip: the suite of a role is a control.

Sabotage, the CI-runnable red and then green: change the include name in hop.yml to
'verdict_hop' (a bare name, which a host cannot find), or add a playbooks/roles symlink, and
these tests fail; restore the file or remove the symlink and they pass.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml

ANSIBLE = Path(__file__).resolve().parents[4]
ROLES = ANSIBLE / "roles"
PLAYBOOKS = ANSIBLE / "playbooks"
TENANT_TASKS = ROLES / "tenant_onboarding" / "tasks"
INCLUDING_FILES = ("hop.yml", "_volumes.yml")
FIRST_ROLE_TASK = "Make the hop group with its fixed gid"
EXPECTED_INCLUDE = "../roles/verdict_hop"


def _includes(path: Path) -> list[dict[str, Any]]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [t["ansible.builtin.include_role"] for t in loaded if "ansible.builtin.include_role" in t]


def _ansible_playbook() -> Path:
    found = Path(sys.executable).parent / "ansible-playbook"
    if not found.exists():
        message = f"{found} is missing: run these tests with the pinned tool environment"
        raise AssertionError(message)
    return found


class PlaybookIncludePathTests(unittest.TestCase):
    def test_no_link_sits_in_the_playbook_directory(self) -> None:
        self.assertFalse((PLAYBOOKS / "roles").is_symlink(), "ansible/playbooks/roles is refused")

    def test_each_including_file_names_the_role_by_playbook_relative_path(self) -> None:
        for name in INCLUDING_FILES:
            with self.subTest(file=name):
                includes = _includes(TENANT_TASKS / name)
                self.assertEqual(includes[0]["name"], EXPECTED_INCLUDE)


class IncludeResolvesTests(unittest.TestCase):
    def test_each_include_runs_the_role_the_way_a_host_does(self) -> None:
        for name in INCLUDING_FILES:
            includes = _includes(TENANT_TASKS / name)
            self.assertEqual(len(includes), 1, f"{name} includes the role once")
            role_name = includes[0]["name"]
            with self.subTest(file=name, name=role_name):
                self._run_probe(role_name)

    def _run_probe(self, role_name: str) -> None:
        # The layout of a host's checkout: a playbook in playbooks/ with the roles one level up,
        # run from the ansible/ directory with an empty config and no roles path.
        with tempfile.TemporaryDirectory() as scratch:
            base = Path(scratch)
            (base / "playbooks").mkdir()
            shutil.copytree(ROLES / "verdict_hop", base / "roles" / "verdict_hop")
            config = base / "ansible.cfg"
            config.write_text("", encoding="utf-8")
            probe = base / "playbooks" / "probe.yml"
            play = [
                {
                    "hosts": "localhost",
                    "connection": "local",
                    "gather_facts": False,
                    "tasks": [
                        {
                            "name": "Include the hop role as a host's tenant apply does",
                            "ansible.builtin.include_role": {"name": role_name},
                            "vars": {"verdict_hop_uids": [30001]},
                        }
                    ],
                }
            ]
            probe.write_text(yaml.safe_dump(play), encoding="utf-8")
            env = {
                "PATH": os.environ.get("PATH", ""),
                "ANSIBLE_CONFIG": str(config),
                "ANSIBLE_NOCOLOR": "1",
                "ANSIBLE_RETRY_FILES_ENABLED": "0",
                "ANSIBLE_LOCALHOST_WARNING": "0",
                "ANSIBLE_INTERPRETER_PYTHON": sys.executable,
            }
            done = subprocess.run(  # noqa: S603
                [str(_ansible_playbook()), "--check", "-i", "localhost,", str(probe)],
                cwd=base,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
            output = done.stdout + done.stderr
            self.assertNotIn("was not found in", output, json.dumps(role_name))
            # Ansible prefixes a task with the role name as the include wrote it, path and all.
            marker = f"TASK [{role_name} : {FIRST_ROLE_TASK}]"
            self.assertIn(marker, output, "the include ran no task of the hop role")


if __name__ == "__main__":
    unittest.main()
