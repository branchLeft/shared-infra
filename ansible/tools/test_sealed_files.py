"""Tests for sealed_files.py: the recipient from the newest look, and placing the pasted blocks.

The log fixtures in fixtures/seal_look/ are cut down from a real run of host-look.yml (run
50572475815, a look at ops1): the lines, their prefixes and their timestamps are the real ones. Only
the check name and the output lines were changed to the host-age-key shape, and the key is made up.
`ops1-host-age-key.runview.txt` has the prefix `gh run view --log` prints (job name, step name, tab,
timestamp); `ops1-host-age-key.api.txt` has the prefix `gh api .../jobs/ID/logs` prints.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

import seal_host_value as seal
import sealed_files as sf

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "seal_look"
RUNVIEW = (FIXTURES / "ops1-host-age-key.runview.txt").read_text(encoding="utf-8")
API = (FIXTURES / "ops1-host-age-key.api.txt").read_text(encoding="utf-8")
FIXTURE_KEY = "age1qpzry9x8gf2tvdw0s3jn54khce6muqpzry9x8gf2tvdw0s3jn54khce6mu"
OTHER_KEY = "age1" + "z" * 58
ARMOR = "-----BEGIN AGE ENCRYPTED FILE-----\nQ0lQSEVS\n-----END AGE ENCRYPTED FILE-----\n"
T1 = "2026-12-20T03:00:00Z"
T2 = "2026-12-20T02:00:00Z"
T3 = "2026-12-20T01:00:00Z"


def look_log(*, host: str = "ops1", key: str | None = FIXTURE_KEY, status: str = "ok") -> str:
    """The real run-view fixture, with its host, its status line and its key changed."""
    text = RUNVIEW.replace("host=ops1", f"host={host}").replace("HOST: ops1", f"HOST: {host}")
    text = text.replace("host_age_public_status: ok", f"host_age_public_status: {status}")
    lines = text.splitlines()
    kept = [line for line in lines if "host_age_public_key:" not in line]
    if key is not None:
        last = lines[-1]
        kept.append(last.split("host_age_public_key:")[0] + f"host_age_public_key: {key}")
    return "\n".join(kept) + "\n"


def runs(*entries: tuple[int, str]) -> str:
    """A gh run list answer: (run id, created time), newest first as gh prints it."""
    return json.dumps(
        [
            {
                "databaseId": run_id,
                "url": f"https://example.invalid/runs/{run_id}",
                "createdAt": created,
                "event": "workflow_dispatch",
                "headBranch": "main",
                "conclusion": "success",
            }
            for run_id, created in entries
        ]
    )


def logs(table: dict[int, str]) -> Callable[[int], str]:
    return lambda run_id: table[run_id]


def newest(runs_json: str, fetch_log: Callable[[int], str], host: str = "ops1") -> sf.Look:
    """The newest look of one host: ops1 unless a test names another."""
    return sf.newest_look(runs_json, fetch_log, host)


class RealLogShapeTests(unittest.TestCase):
    """Written first: red where the key line is only found without any prefix."""

    def test_the_key_is_found_in_a_log_with_the_run_view_prefix(self) -> None:
        found = newest(runs((1, T1)), logs({1: RUNVIEW}))
        self.assertEqual(found.key, FIXTURE_KEY)

    def test_the_key_is_found_in_a_log_with_the_api_prefix_and_a_leading_bom(self) -> None:
        found = newest(runs((1, T1)), logs({1: "\ufeff" + API}))
        self.assertEqual(found.key, FIXTURE_KEY)


class NewestOps1LookTests(unittest.TestCase):
    """Written first: red where the first run holding any one key was taken."""

    def test_another_hosts_newer_key_is_never_taken(self) -> None:
        table = {1: look_log(host="app1", key=OTHER_KEY), 2: look_log(key=FIXTURE_KEY)}
        found = newest(runs((1, T1), (2, T2)), logs(table))
        self.assertEqual(found.key, FIXTURE_KEY)

    def test_a_look_of_another_check_is_not_the_run(self) -> None:
        other_check = look_log().replace("check=host-age-key", "check=backup-status")
        table = {1: other_check, 2: look_log(key=FIXTURE_KEY)}
        found = newest(runs((1, T1), (2, T2)), logs(table))
        self.assertEqual(found.key, FIXTURE_KEY)

    def test_a_newest_run_without_a_key_refuses_and_never_falls_back(self) -> None:
        for status, key in (("absent", None), ("malformed", None), ("ok", "age1short")):
            table = {1: look_log(status=status, key=key), 2: look_log(key=FIXTURE_KEY)}
            with self.subTest(status=status), self.assertRaises(seal.RefusalError):
                newest(runs((1, T1), (2, T2)), logs(table))

    def test_a_run_with_two_keys_refuses(self) -> None:
        two = look_log(key=FIXTURE_KEY) + look_log(key=OTHER_KEY).splitlines()[-1] + "\n"
        with self.assertRaises(seal.RefusalError):
            newest(runs((1, T1)), logs({1: two}))

    def test_two_header_lines_for_ops1_in_one_log_refuse(self) -> None:
        with self.assertRaises(seal.RefusalError):
            newest(runs((1, T1)), logs({1: RUNVIEW + RUNVIEW}))

    def test_a_header_with_a_failed_exit_is_not_the_run(self) -> None:
        failed = look_log().replace("exit=0", "exit=1")
        found = newest(runs((1, T1), (2, T2)), logs({1: failed, 2: look_log()}))
        self.assertEqual(found.key, FIXTURE_KEY)

    def test_the_newest_by_time_wins_whatever_the_list_order(self) -> None:
        table = {1: look_log(key=OTHER_KEY), 2: look_log(key=FIXTURE_KEY)}
        found = newest(runs((1, T3), (2, T1)), logs(table))
        self.assertEqual(found.key, FIXTURE_KEY)

    def test_no_run_for_ops1_at_all_refuses(self) -> None:
        with self.assertRaises(seal.RefusalError):
            newest(runs((1, T1)), logs({1: look_log(host="app1")}))

    def test_a_run_that_is_not_a_dispatch_on_main_or_not_a_success_is_skipped(self) -> None:
        listed = json.loads(runs((1, T1), (2, T2)))
        listed[0]["headBranch"] = "feature"
        found = newest(json.dumps(listed), logs({1: look_log(key=OTHER_KEY), 2: look_log()}))
        self.assertEqual(found.key, FIXTURE_KEY)
        listed = json.loads(runs((1, T1), (2, T2)))
        listed[0]["event"] = "push"
        found = newest(json.dumps(listed), logs({1: look_log(key=OTHER_KEY), 2: look_log()}))
        self.assertEqual(found.key, FIXTURE_KEY)

    def test_the_run_list_is_asked_for_dispatches_on_main_that_succeeded(self) -> None:
        argv = sf.runs_argv()
        for pair in (
            ("--workflow", "host-look.yml"),
            ("--branch", "main"),
            ("--event", "workflow_dispatch"),
            ("--status", "success"),
        ):
            with self.subTest(pair=pair):
                self.assertEqual(argv[argv.index(pair[0]) + 1], pair[1])

    def test_the_header_names_the_host_the_check_and_exit_zero(self) -> None:
        self.assertEqual(sf.header_line("db1"), "host-look host=db1 check=host-age-key exit=0")


class RecipientTests(unittest.TestCase):
    """The recipient file is written from the newest look, and never silently replaced."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.folder = self.tmp / "sealed" / "ops1"
        self.target = self.folder / seal.RECIPIENT_FILE

    def record(self, *, key: str = FIXTURE_KEY, replace: bool = False) -> str:
        return sf.record_recipient(
            "ops1",
            replace=replace,
            runs_json=lambda: runs((1, T1)),
            log_of=logs({1: look_log(key=key)}),
            folder=self.folder,
        )

    def test_a_missing_file_is_written_and_the_message_names_the_run_and_the_key(self) -> None:
        message = self.record()
        self.assertEqual(self.target.read_bytes(), (FIXTURE_KEY + "\n").encode("ascii"))
        for needle in (
            "https://example.invalid/runs/1",
            T1,
            FIXTURE_KEY,
            seal.fingerprint(FIXTURE_KEY),
        ):
            self.assertIn(needle, message)

    def test_the_same_key_again_says_so_and_changes_nothing(self) -> None:
        self.record()
        before = self.target.stat().st_mtime_ns
        message = self.record()
        self.assertIn("already holds this key; nothing changed", message)
        self.assertEqual(self.target.stat().st_mtime_ns, before)

    def test_a_different_key_is_refused_unless_replace_is_given(self) -> None:
        self.record()
        with self.assertRaises(seal.RefusalError) as caught:
            self.record(key=OTHER_KEY)
        self.assertIn("--replace", str(caught.exception))
        self.assertEqual(self.target.read_bytes(), (FIXTURE_KEY + "\n").encode("ascii"))

    def test_a_different_key_is_replaced_with_replace(self) -> None:
        self.record()
        self.record(key=OTHER_KEY, replace=True)
        self.assertEqual(self.target.read_bytes(), (OTHER_KEY + "\n").encode("ascii"))

    def test_a_malformed_file_is_refused_without_replace_and_nothing_is_changed(self) -> None:
        self.folder.mkdir(parents=True)
        self.target.write_bytes(b"not a key")
        with self.assertRaises(seal.RefusalError):
            self.record()
        self.assertEqual(self.target.read_bytes(), b"not a key")

    def test_a_look_with_two_keys_writes_nothing(self) -> None:
        two = look_log(key=FIXTURE_KEY) + look_log(key=OTHER_KEY).splitlines()[-1] + "\n"
        with self.assertRaises(seal.RefusalError):
            sf.record_recipient(
                "ops1",
                replace=False,
                runs_json=lambda: runs((1, T1)),
                log_of=logs({1: two}),
                folder=self.folder,
            )
        self.assertFalse(self.target.exists())


class PlaceTests(unittest.TestCase):
    """The pasted blocks are checked all together, then written byte for byte."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.folder = self.tmp / "sealed" / "ops1"

    def block(self, name: str = "db-pass", access: str = "root", host: str = "ops1") -> str:
        return f"SEALED {host} {name} {access}\n{ARMOR}"

    def place(self, text: str, *, replace: bool = False) -> str:
        return sf.place_blocks("ops1", text, replace=replace, folder=self.folder)

    def test_a_block_printed_by_the_owner_program_is_accepted_byte_for_byte(self) -> None:
        sealed = [seal.Sealed(seal.Item("db-pass", "root"), ARMOR.encode("ascii"))]
        text = seal.render("ops1", sealed)
        self.place(text)
        self.assertEqual((self.folder / "db-pass.age").read_bytes(), ARMOR.encode("ascii"))

    def test_the_header_line_is_never_written_into_the_file(self) -> None:
        self.place(self.block())
        self.assertFalse((self.folder / "db-pass.age").read_bytes().startswith(b"SEALED"))

    def test_carriage_returns_spaces_at_line_ends_and_blank_lines_around_blocks_are_tolerated(
        self,
    ) -> None:
        text = "\r\n\n" + self.block().replace("\n", "  \r\n") + "\n\r\n"
        self.place(text)
        self.assertEqual((self.folder / "db-pass.age").read_bytes(), ARMOR.encode("ascii"))

    def test_each_refusal_names_its_reason_and_writes_nothing(self) -> None:
        body = "QUJD" * 16
        cases: dict[str, tuple[str, str]] = {
            "text outside a block": ("hello\n" + self.block(), "outside a block"),
            "header for another host": (self.block(host="db1"), "not ops1"),
            "bad name": (self.block(name="Bad_Name"), "must match"),
            "bad access": (self.block(access="world"), "is not one of"),
            "no BEGIN line": (
                "SEALED ops1 db-pass root\n" + body + "\n" + seal.ARMOR_END + "\n",
                "no BEGIN",
            ),
            "no END line": (
                "SEALED ops1 db-pass root\n" + seal.ARMOR_BEGIN + "\n" + body + "\n",
                "no END",
            ),
            "body line too long": (
                f"SEALED ops1 db-pass root\n{seal.ARMOR_BEGIN}\n{'A' * 65}\n{seal.ARMOR_END}\n",
                "not base64",
            ),
            "body line not base64": (
                f"SEALED ops1 db-pass root\n{seal.ARMOR_BEGIN}\nnot base64!\n{seal.ARMOR_END}\n",
                "not base64",
            ),
            "blank line inside a block": (
                f"SEALED ops1 db-pass root\n{seal.ARMOR_BEGIN}\n{body}\n\n{seal.ARMOR_END}\n",
                "not base64",
            ),
            "no block at all": ("\n\n  \n", "no SEALED block"),
        }
        for label, (text, needle) in cases.items():
            with self.subTest(label), self.assertRaises(seal.RefusalError) as caught:
                self.place(text)
            self.assertIn(needle, str(caught.exception))
            self.assertFalse(self.folder.exists() and any(self.folder.iterdir()))

    def test_place_writes_nothing_when_a_later_block_would_overwrite_a_file(self) -> None:
        self.folder.mkdir(parents=True)
        (self.folder / "smtp-pass.age").write_bytes(b"old")
        with self.assertRaises(seal.RefusalError):
            self.place(self.block("db-pass") + self.block("smtp-pass"))
        self.assertFalse((self.folder / "db-pass.age").exists())
        self.assertEqual((self.folder / "smtp-pass.age").read_bytes(), b"old")

    def test_the_controller_access_is_refused_for_a_paste_placed_for_db1(self) -> None:
        with self.assertRaises(seal.RefusalError) as caught:
            sf.place_blocks(
                "db1",
                self.block(host="db1", access="provisioning-controller"),
                replace=False,
                folder=self.folder,
            )
        self.assertIn("ops1 only", str(caught.exception))
        self.assertFalse(self.folder.exists())

    def test_a_duplicate_name_in_one_paste_is_refused(self) -> None:
        with self.assertRaises(seal.RefusalError) as caught:
            self.place(self.block() + self.block())
        self.assertIn("twice", str(caught.exception))
        self.assertFalse(self.folder.exists())

    def test_an_existing_file_is_refused_without_replace_and_kept(self) -> None:
        self.folder.mkdir(parents=True)
        (self.folder / "db-pass.age").write_bytes(b"old")
        with self.assertRaises(seal.RefusalError) as caught:
            self.place(self.block())
        self.assertIn("--replace", str(caught.exception))
        self.assertEqual((self.folder / "db-pass.age").read_bytes(), b"old")

    def test_an_existing_file_is_replaced_with_replace(self) -> None:
        self.folder.mkdir(parents=True)
        (self.folder / "db-pass.age").write_bytes(b"old")
        self.place(self.block(), replace=True)
        self.assertEqual((self.folder / "db-pass.age").read_bytes(), ARMOR.encode("ascii"))

    def test_place_writes_nothing_when_any_block_is_bad(self) -> None:
        bad_second = self.block("smtp-pass") + self.block("other", host="db1")
        with self.assertRaises(seal.RefusalError):
            self.place(self.block("db-pass") + bad_second)
        self.assertFalse(self.folder.exists())

    def test_the_entries_for_owner_vars_are_printed_from_the_access_word(self) -> None:
        text = self.block("db-pass", "root") + self.block("smtp-pass", "provisioning-controller")
        message = self.place(text)
        for needle in (
            "  - name: db-pass\n    src: sealed/ops1/db-pass.age\n"
            "    dest: /etc/branchleft/sealed/db-pass\n    owner: root\n    group: root\n"
            "    mode: '0600'",
            "  - name: smtp-pass\n    src: sealed/ops1/smtp-pass.age\n"
            "    dest: /etc/branchleft/sealed/smtp-pass\n    owner: root\n"
            "    group: provisioning-controller\n    mode: '0640'",
        ):
            self.assertIn(needle, message)

    def test_recipient_is_not_read_or_written_by_place(self) -> None:
        self.place(self.block())
        self.assertEqual([p.name for p in self.folder.iterdir()], ["db-pass.age"])


class Micros1PlaceTests(unittest.TestCase):
    """micros1 takes the same pasted blocks as any host; the controller group stays ops1's alone."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.folder = self.tmp / "sealed" / "micros1"

    def test_root_blocks_for_micros1_are_written_byte_for_byte(self) -> None:
        names = ["storage-gateway-master-secret", "storage-gateway-upstream-key-id"]
        sealed = [seal.Sealed(seal.Item(name, "root"), ARMOR.encode("ascii")) for name in names]
        sf.place_blocks(
            "micros1", seal.render("micros1", sealed), replace=False, folder=self.folder
        )
        for name in names:
            self.assertEqual((self.folder / f"{name}.age").read_bytes(), ARMOR.encode("ascii"))

    def test_a_block_sealed_for_micros1_is_refused_when_placed_as_ops1(self) -> None:
        text = seal.render("micros1", [seal.Sealed(seal.Item("gw", "root"), ARMOR.encode("ascii"))])
        with self.assertRaises(seal.RefusalError):
            sf.place_blocks("ops1", text, replace=False, folder=self.tmp / "sealed" / "ops1")
        self.assertFalse((self.tmp / "sealed" / "ops1").exists())

    def test_the_controller_access_is_refused_for_micros1(self) -> None:
        text = seal.render(
            "micros1",
            [seal.Sealed(seal.Item("gw", "provisioning-controller"), ARMOR.encode("ascii"))],
        )
        with self.assertRaises(seal.RefusalError):
            sf.place_blocks("micros1", text, replace=False, folder=self.folder)
        self.assertFalse(self.folder.exists())


if __name__ == "__main__":
    unittest.main()
