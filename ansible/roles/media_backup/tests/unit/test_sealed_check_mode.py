"""The sealed settings file: check mode accepts an entry declared but not yet on the host.

A real apply refuses an absent file.

The role's check is tasks/_sealed_settings.yml. The test runs that file alone on localhost, with a
settings path that does not exist and a temporary folder, through ansible-playbook (ANSIBLE_PLAYBOOK
chooses the binary). Three cases: check mode with the name declared passes; a real run with the file
absent is refused; check mode with the name not declared is refused.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parents[2]
TASK_FILE = ROLE / "tasks" / "_sealed_settings.yml"


def _binary() -> str:
    found = os.environ.get("ANSIBLE_PLAYBOOK") or shutil.which("ansible-playbook")
    return found or "ansible-playbook"


def _run(settings: Path, declared: list[dict[str, str]], check: bool) -> tuple[int, str]:
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {
                "media_backup_enabled": True,
                "media_backup_settings_file": str(settings),
                "host_age_identity_sealed": declared,
            },
            "tasks": [{"include_tasks": str(TASK_FILE)}],
        }
    ]
    with tempfile.TemporaryDirectory() as work:
        playbook = Path(work) / "play.yml"
        playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
        args = [_binary(), "-i", "localhost,", "-c", "local", str(playbook)]
        if check:
            args.append("--check")
        # A fixed argument list, no shell; every value is ours.
        result = subprocess.run(  # noqa: S603
            args,
            capture_output=True,
            text=True,
            cwd=work,
            env={**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_RETRY_FILES_ENABLED": "0"},
            check=False,
        )
    output = result.stdout + result.stderr
    return result.returncode, output


class SealedCheckModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp())
        self.settings = self.folder / "media-backup"
        self.addCleanup(shutil.rmtree, self.folder, True)

    def test_check_mode_accepts_a_declared_entry_not_yet_on_the_host(self) -> None:
        code, output = _run(self.settings, [{"name": "media-backup"}], check=True)
        self.assertEqual(code, 0, output[-2000:])

    def test_a_real_apply_still_refuses_the_absent_file(self) -> None:
        code, output = _run(self.settings, [{"name": "media-backup"}], check=False)
        self.assertNotEqual(code, 0, output[-2000:])
        self.assertIn("is not on the host", output)

    def test_check_mode_refuses_an_absent_file_nobody_declared(self) -> None:
        code, output = _run(self.settings, [{"name": "some-other-entry"}], check=True)
        self.assertNotEqual(code, 0, output[-2000:])
        self.assertIn("is not on the host", output)


if __name__ == "__main__":
    unittest.main()
