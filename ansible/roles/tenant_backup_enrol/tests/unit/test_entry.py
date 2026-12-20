"""Tests for branchleft_enrol_tenant_backup_entry.py, as an ordinary user: the root-owned checks
run with the owner the test files really have (owner_uid is passed in), and the exec is a fake
that records what it would have run."""

import os
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve()
ROLE_FILES = HERE.parents[2] / "files"
sys.path.insert(0, str(ROLE_FILES))

import branchleft_enrol_tenant_backup_entry as entry  # noqa: E402


class Refused(Exception):
    pass


class EntryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name).resolve()
        self.uid = os.getuid()
        self.record = self.root / "record" / "controller-stack.json"
        self.record.parent.mkdir()
        self.record.write_text("{}")
        os.chmod(self.record, 0o640)
        self.script = self.root / "scripts" / "enrol_tenant_backup.py"
        self.script.parent.mkdir()
        self.script.write_text("")
        os.chmod(self.script, 0o644)
        self.calls: list[tuple[str, list[str], dict[str, str]]] = []

    def execve(self, program, argv, env):
        self.calls.append((program, argv, env))
        return 0

    def run_entry(self, argv, **overrides):
        kwargs = dict(
            euid=0,
            owner_uids=(entry.ROOT_UID, self.uid),
            record=str(self.record),
            script=str(self.script),
            execve=self.execve,
        )
        kwargs.update(overrides)
        try:
            return entry.run(argv, **kwargs)
        except SystemExit as exc:
            raise Refused(exc.code) from None

    def test_one_slug_runs_the_enrolment_with_that_slug_and_the_record(self) -> None:
        self.run_entry(["bravo"])
        self.assertEqual(len(self.calls), 1)
        program, argv, env = self.calls[0]
        self.assertEqual(program, entry.PYTHON)
        self.assertEqual(argv, [entry.PYTHON, "-B", str(self.script), "--tenant", "bravo", "--controller-record", str(self.record)])
        self.assertEqual(env, entry.CHILD_ENVIRONMENT)

    def test_the_child_gets_no_environment_of_the_callers(self) -> None:
        os.environ["ENROL_PROBE_VARIABLE"] = "must-not-pass"
        self.addCleanup(os.environ.pop, "ENROL_PROBE_VARIABLE", None)
        self.run_entry(["bravo"])
        self.assertNotIn("ENROL_PROBE_VARIABLE", self.calls[0][2])

    def test_only_one_argument_that_is_a_slug_is_accepted(self) -> None:
        cases = [
            [],
            ["bravo", "extra"],
            ["--tenant=bravo"],
            ["-bravo"],
            ["../bravo"],
            ["bravo/x"],
            ["Bravo"],
            ["bra_vo"],
            ["bravo x"],
            [""],
            ["a" * 27],
            ["-"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                with self.assertRaises(Refused):
                    self.run_entry(argv)
        self.assertEqual(self.calls, [])

    def test_a_slug_of_the_longest_allowed_length_is_accepted(self) -> None:
        self.run_entry(["a" + "b" * 24 + "c"])
        self.assertEqual(len(self.calls), 1)

    def test_not_root_is_refused(self) -> None:
        with self.assertRaises(Refused):
            self.run_entry(["bravo"], euid=1000)
        self.assertEqual(self.calls, [])

    def test_a_linked_record_is_refused(self) -> None:
        link = self.root / "record" / "link.json"
        os.symlink(self.record, link)
        with self.assertRaises(Refused):
            self.run_entry(["bravo"], record=str(link))
        self.assertEqual(self.calls, [])

    def test_a_record_another_user_could_write_is_refused(self) -> None:
        os.chmod(self.record, 0o664)
        with self.assertRaises(Refused):
            self.run_entry(["bravo"])
        self.assertEqual(self.calls, [])

    def test_a_record_with_the_wrong_owner_is_refused(self) -> None:
        with self.assertRaises(Refused):
            self.run_entry(["bravo"], owner_uids=(entry.ROOT_UID,))
        self.assertEqual(self.calls, [])

    def test_a_directory_on_the_way_that_is_writable_is_refused(self) -> None:
        os.chmod(self.record.parent, 0o775)
        with self.assertRaises(Refused):
            self.run_entry(["bravo"])
        self.assertEqual(self.calls, [])

    def test_a_missing_record_is_refused(self) -> None:
        with self.assertRaises(Refused):
            self.run_entry(["bravo"], record=str(self.root / "nowhere" / "x.json"))
        self.assertEqual(self.calls, [])

    def test_a_script_that_is_not_the_releases_file_is_refused(self) -> None:
        os.chmod(self.script, 0o666)
        with self.assertRaises(Refused):
            self.run_entry(["bravo"])
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
