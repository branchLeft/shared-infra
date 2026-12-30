"""A round trip of seal_host_value.py through the real `age` binary, and the recipient files' acceptance.

The other tests of the sealing tool replace `age`. These do not: they run the tool's run() with the
real `age` and `age-keygen` that the units leg of CI installs (the "Install age for the role unit
tests" step in .github/workflows/ansible.yml). A throwaway key pair is made in a temporary folder, a
dummy value is sealed to its public half, and `age -d` opens it again, to the same bytes. Each
recipient.pub under files/sealed/ must also be accepted by real `age` as a recipient.

Where `age` or `age-keygen` is not on the PATH, the tests are skipped with the reason. The role unit
runner counts a skip as not passed, so a leg without `age` fails rather than passing quietly.
"""

from __future__ import annotations

import shutil
import subprocess  # noqa: S404
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Final

ROLE: Final = Path(__file__).resolve().parents[2]
TOOLS: Final = ROLE.parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import seal_host_value as seal  # noqa: E402

AGE_TOOLS: Final = ("age", "age-keygen")
MISSING: Final = [tool for tool in AGE_TOOLS if shutil.which(tool) is None]
SKIP_REASON: Final = (
    f"{', '.join(MISSING)} not on PATH; CI's units leg installs age (the 'Install age for the role "
    "unit tests' step of ansible.yml)"
)
# A made-up value: text, a NUL byte and a line break, so that a byte-exact comparison is tested.
DUMMY: Final = b"dummy value, not a secret\n\x00 second line"


def run_tool(argv: list[str], stdin: bytes = b"") -> bytes:
    """Run a tool that must exist, with stdin, and return its standard output."""
    return subprocess.run(  # noqa: S603
        argv,  # noqa: S607
        input=stdin,
        check=True,
        capture_output=True,
    ).stdout


@unittest.skipIf(bool(MISSING), SKIP_REASON)
class RealAgeTests(unittest.TestCase):
    """The sealing tool, with the real age, against a throwaway key and the committed recipients."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_a_value_sealed_to_a_throwaway_key_opens_to_the_same_bytes(self) -> None:
        identity = self.tmp / "identity.txt"
        run_tool(["age-keygen", "-pq", "-o", str(identity)])
        public = run_tool(["age-keygen", "-y", str(identity)]).decode("ascii").strip()
        self.assertTrue(public.startswith("age1pq1"))
        self.assertIsNotNone(seal.KEY_PATTERN.fullmatch(public))
        folder = self.tmp / "sealed"
        folder.mkdir()
        (folder / seal.RECIPIENT_FILE).write_bytes((public + "\n").encode("ascii"))
        for access in sorted(seal.ACCESS):
            with self.subTest(access=access):
                sealed = seal.run(
                    "ops1",
                    [seal.Item("dummy-value", access)],
                    lambda _item: DUMMY,
                    lambda: True,
                    sealed_dir=folder,
                    say=lambda _text: None,
                )
                self.assertTrue(sealed[0].armored.startswith(seal.ARMOR_BEGIN.encode("ascii")))
                armored = self.tmp / f"{access}.age"
                armored.write_bytes(sealed[0].armored)
                opened = run_tool(["age", "-d", "-i", str(identity), str(armored)])
                self.assertEqual(opened, seal.envelope(access, DUMMY))

    def test_each_committed_recipient_file_is_a_key_real_age_accepts(self) -> None:
        files = sorted(seal.SEALED_ROOT.glob(f"*/{seal.RECIPIENT_FILE}"))
        self.assertTrue(files, f"no {seal.RECIPIENT_FILE} under {seal.SEALED_ROOT}")
        for path in files:
            with self.subTest(host=path.parent.name):
                key = seal.read_recipient(path)
                encrypted = run_tool(["age", "-r", key], stdin=b"probe")
                self.assertTrue(encrypted.startswith(b"age-encryption.org/v1"))


if __name__ == "__main__":
    unittest.main()
