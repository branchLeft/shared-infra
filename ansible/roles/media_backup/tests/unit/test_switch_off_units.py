"""A switch turned off after on stops its timer and service; a host without them is unchanged.

The localhost run proves the host that never had the units: with the switch off and the unit
folder empty, the play changes nothing and fails nothing. The task shape is read from the task
file as plain YAML, each value narrowed with isinstance: the look and the stop are gated on the
switch being off, the stop also on each unit file existing, and the timer is named before the
service. The stop itself runs only on a real host with systemd, so its own proof is the Molecule
scenario.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
SWITCH = "not (media_backup_enabled | bool)"
LOOK = "Look at the role's units while the switch is off"
STOP = "Stop and disable the role's timer and service on a switched-off host that has them"


def _binary() -> str:
    found = os.environ.get("ANSIBLE_PLAYBOOK") or shutil.which("ansible-playbook")
    return found or "ansible-playbook"


def _tasks() -> list[object]:
    loaded: object = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, list) else []


def _task(name: str) -> dict[str, object]:
    found = [t for t in _tasks() if isinstance(t, dict) and t.get("name") == name]
    (only,) = found  # exactly one task of that name, or the test errors
    return only


def _mapping(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _sequence(value: object) -> list[object]:
    return value if isinstance(value, list) else []


class SwitchOffUnitTests(unittest.TestCase):
    def test_the_units_are_looked_at_only_while_the_switch_is_off(self) -> None:
        self.assertEqual(_task(LOOK)["when"], SWITCH)

    def test_the_stop_runs_only_while_off_and_only_for_a_unit_that_exists(self) -> None:
        stop = _task(STOP)
        self.assertEqual(stop["when"], [SWITCH, "item.stat.exists"])
        module = _mapping(stop["ansible.builtin.systemd_service"])
        self.assertIs(module.get("enabled"), False)
        self.assertEqual(module.get("state"), "stopped")

    def test_the_timer_is_stopped_before_the_service_it_starts(self) -> None:
        items = [str(item) for item in _sequence(_task(LOOK)["loop"])]
        self.assertLess(
            items.index("{{ media_backup_timer_unit }}"),
            items.index("{{ media_backup_service_unit }}"),
        )

    def test_a_host_that_never_had_the_units_changes_nothing(self) -> None:
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        play = folder / "play.yml"
        play.write_text(
            "- hosts: localhost\n"
            "  connection: local\n"
            "  gather_facts: false\n"
            "  roles:\n"
            f"    - role: {ROLE}\n",
            encoding="utf-8",
        )
        # The unit folder is a role constant (vars/main.yml), so it is set as an extra variable,
        # the one input that outranks it, and only in this test. A fixed argument list, no shell.
        result = subprocess.run(  # noqa: S603
            [
                _binary(),
                "-i",
                "localhost,",
                "-c",
                "local",
                "-e",
                f"media_backup_unit_dir={folder}",
                str(play),
            ],
            capture_output=True,
            text=True,
            cwd=folder,
            env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_RETRY_FILES_ENABLED": "0"},
            check=False,
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output[-2000:])
        self.assertIn("changed=0", output[-2000:])
        self.assertIn("failed=0", output[-2000:])


if __name__ == "__main__":
    unittest.main()
