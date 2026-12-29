"""Every sealed path any role expects is a legal sealed name.

host_age_identity installs a sealed value only under the name its entry gives, and refuses a name
outside the closed list (tasks/_sealed.yml: the name is lowercase letters, digits and hyphens, and
the destination is /etc/branchleft/sealed/ plus that name). A role that expects a path the entry can
never produce fails on a real host, so this scans every role's files, Molecule scenarios included,
and holds each expected path to the same rule. The Molecule stand-ins are scanned too, so a
stand-in cannot pass where a real entry would be refused.
"""

import re
import unittest
from pathlib import Path

ANSIBLE = Path(__file__).resolve().parents[4]
ROLES = ANSIBLE / "roles"
SEALED_DIR = "/etc/branchleft/sealed/"
# The name rule of tasks/_sealed.yml, verbatim. \Z, not $, so a trailing line break does not pass.
NAME_RULE = re.compile(r"\A[a-z][a-z0-9-]{0,62}\Z")
# A name is the letters, digits, dots, hyphens and underscores that end at a space, a quote or the
# end of the line. A placeholder (<name>) or a pattern ([a-z0-9-]+$) is not a name a role expects.
# A name never ends in a dot: a dot after a path in prose is the end of the sentence, not part of it.
EXPECTED = re.compile(
    re.escape(SEALED_DIR) + r"([A-Za-z0-9_-]|[A-Za-z0-9._-]*[A-Za-z0-9_-])(?=[\s'\"),]|$)",
    re.MULTILINE,
)
TEXT_SUFFIXES = {".yml", ".yaml", ".py", ".j2"}
# The working folders host_age_identity makes for itself under the sealed folder. They are not
# sealed values a role expects, so they are not names of an entry.
ROLE_WORKING_NAMES = {".staging"}


def _expected_paths() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for path in sorted(ROLES.rglob("*")):
        if not path.is_file() or path.suffix not in TEXT_SUFFIXES:
            continue
        if ".ruff_cache" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        for match in EXPECTED.finditer(text):
            name = match.group(1)
            if name in ROLE_WORKING_NAMES:
                continue
            found.append((str(path.relative_to(ANSIBLE)), name))
    return found


class SealedNameTests(unittest.TestCase):
    def test_the_scan_finds_the_sealed_paths_the_roles_expect(self) -> None:
        # The positive control: the scan reads real expectations, so a scan that found nothing
        # would not pass for a strict one.
        names = {name for _, name in _expected_paths()}
        self.assertIn("media-backup", names)
        self.assertIn("binlog-pull-db-password", names)

    def test_every_sealed_path_a_role_expects_is_a_legal_sealed_name(self) -> None:
        illegal = [
            f"{where}: {SEALED_DIR}{name}"
            for where, name in _expected_paths()
            if NAME_RULE.match(name) is None
        ]
        self.assertEqual(illegal, [], "a sealed path no entry can produce")


if __name__ == "__main__":
    unittest.main()
