"""Unit tests for the tenant mail reader: the gauge it writes for each site, and what it refuses.

These build a stack tree in a temporary directory, owned by the test user, and run the program's own
functions on it. No host, no root, no systemd.
"""

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

ROLE = Path(__file__).resolve().parents[2]
PROGRAM = ROLE / "files" / "branchleft_tenant_mail_reader.py"


def load_program() -> ModuleType:
    spec = importlib.util.spec_from_file_location("branchleft_tenant_mail_reader", PROGRAM)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load the mail reader program")  # noqa: EM101,TRY003
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reader = load_program()
OWNER = os.getuid()


def stack(transport: object, extra: dict[str, object] | None = None) -> str:
    environment: dict[str, object] = {"size": "small", "hostSecret": "do-not-print"}
    if transport is not None:
        environment["mail__transport"] = transport
    environment.update(extra or {})
    return json.dumps({"services": {"ghost-a": {"environment": environment}}})


class MailReaderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.opt = self.root / "opt"
        self.out = self.root / "out"
        self.opt.mkdir()
        self.out.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def site(self, slug: str, text: str | None) -> Path:
        directory = self.opt / slug
        directory.mkdir(exist_ok=True)
        if text is not None:
            (directory / "compose.yml").write_text(text, encoding="utf-8")
            os.chmod(directory / "compose.yml", 0o644)
        return directory

    def run_reader(self) -> tuple[int, list[str]]:
        result: tuple[int, list[str], bool] = reader.run(
            self.opt, self.out, 1000.0, owner_uid=OWNER
        )
        return result[0], result[1]

    def heartbeat_value(self, metric: str) -> str:
        text = (self.out / reader.HEARTBEAT_FILE).read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith(metric + " "):
                value: str = line.rsplit(" ", 1)[1]
                return value
        raise AssertionError("heartbeat line missing")  # noqa: EM101,TRY003

    def gauge(self, slug: str) -> str | None:
        path = self.out / f"{slug}{reader.OUTPUT_SUFFIX}"
        if not path.exists():
            return None
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith(reader.HELD_METRIC + "{"):
                return line.rsplit(" ", 1)[1]
        raise AssertionError("gauge line missing")  # noqa: EM101,TRY003


class HeldValues(MailReaderTest):
    def test_stub_is_held_one(self) -> None:
        self.site("alpha", stack("stub"))
        self.run_reader()
        self.assertEqual(self.gauge("alpha"), "1")

    def test_smtp_is_open_zero(self) -> None:
        self.site("bravo", stack("SMTP"))
        self.run_reader()
        self.assertEqual(self.gauge("bravo"), "0")

    def test_gauge_carries_only_the_tenant_label(self) -> None:
        self.site("alpha", stack("stub"))
        self.run_reader()
        text = (self.out / "alpha.mail.prom").read_text(encoding="utf-8")
        self.assertIn(f'{reader.HELD_METRIC}{{tenant="alpha"}} 1', text)
        self.assertNotIn("do-not-print", text)
        self.assertNotIn("hostSecret", text)
        self.assertNotIn("size", text)

    def test_heartbeat_written_with_no_tenant_label(self) -> None:
        self.run_reader()
        text = (self.out / reader.HEARTBEAT_FILE).read_text(encoding="utf-8")
        self.assertIn(f"{reader.HEARTBEAT_METRIC} 1000.000", text)
        self.assertNotIn("tenant=", text)


class Refusals(MailReaderTest):
    def test_missing_setting_writes_no_gauge(self) -> None:
        self.site("alpha", stack(None))
        _, notes = self.run_reader()
        self.assertIsNone(self.gauge("alpha"))
        self.assertTrue(any("alpha: refused" in note for note in notes))

    def test_unknown_value_writes_no_gauge(self) -> None:
        self.site("alpha", stack("sendgrid"))
        self.run_reader()
        self.assertIsNone(self.gauge("alpha"))

    def test_non_string_value_writes_no_gauge(self) -> None:
        self.site("alpha", stack(1))
        self.run_reader()
        self.assertIsNone(self.gauge("alpha"))

    def test_not_json_writes_no_gauge_and_does_not_echo_the_file(self) -> None:
        self.site("alpha", "secret-text {not json")
        _, notes = self.run_reader()
        self.assertIsNone(self.gauge("alpha"))
        self.assertFalse(any("secret-text" in note for note in notes))

    def test_missing_ghost_service_refused(self) -> None:
        self.site("alpha", json.dumps({"services": {"other": {}}}))
        self.run_reader()
        self.assertIsNone(self.gauge("alpha"))

    def test_group_writable_stack_file_refused(self) -> None:
        directory = self.site("alpha", stack("stub"))
        os.chmod(directory / "compose.yml", 0o664)  # noqa: S103 - a deliberate group-writable fixture
        self.run_reader()
        self.assertIsNone(self.gauge("alpha"))

    def test_symlinked_stack_file_refused(self) -> None:
        directory = self.site("alpha", None)
        real = self.root / "elsewhere.yml"
        real.write_text(stack("stub"), encoding="utf-8")
        os.symlink(real, directory / "compose.yml")
        self.run_reader()
        self.assertIsNone(self.gauge("alpha"))

    def test_hard_linked_stack_file_refused(self) -> None:
        directory = self.site("alpha", stack("stub"))
        os.link(directory / "compose.yml", self.root / "second-name")
        _, notes = self.run_reader()
        self.assertIsNone(self.gauge("alpha"))
        self.assertIn("alpha: refused (the stack file has more than one link)", notes)

    def test_oversized_stack_file_refused(self) -> None:
        self.site("alpha", stack("stub", {"padding": "x" * reader.MAX_BYTES}))
        _, notes = self.run_reader()
        self.assertIsNone(self.gauge("alpha"))
        self.assertIn("alpha: refused (the stack file is larger than 256 KiB)", notes)

    def test_missing_stack_file_is_silent(self) -> None:
        self.site("alpha", None)
        _, notes = self.run_reader()
        self.assertIsNone(self.gauge("alpha"))
        self.assertFalse(any("alpha" in note for note in notes))

    def test_reserved_slug_is_not_read(self) -> None:
        self.site("reader", stack("stub"))
        self.run_reader()
        self.assertFalse((self.out / "reader.mail.prom").exists())


class StaleRemoval(MailReaderTest):
    def test_a_site_that_fails_loses_its_old_gauge(self) -> None:
        self.site("alpha", stack("stub"))
        self.run_reader()
        self.assertEqual(self.gauge("alpha"), "1")
        (self.opt / "alpha" / "compose.yml").write_text("not json", encoding="utf-8")
        _, notes = self.run_reader()
        self.assertIsNone(self.gauge("alpha"))
        self.assertTrue(any("removed" in note for note in notes))

    def test_a_file_this_program_did_not_write_is_kept(self) -> None:
        other = self.out / "beta.mail.prom"
        other.write_text("# written by someone else\n", encoding="utf-8")
        self.run_reader()
        self.assertTrue(other.exists())

    def test_the_tenant_metrics_files_are_not_touched(self) -> None:
        tenant = self.out / "alpha.prom"
        tenant.write_text("# written by branchleft_tenant_metrics_reader\n", encoding="utf-8")
        self.run_reader()
        self.assertTrue(tenant.exists())


class SabotageGuard(MailReaderTest):
    """Fails if the gauge is ever fixed at 0 for a held site: proves the value is read."""

    def test_held_site_reads_one_not_a_constant(self) -> None:
        self.site("alpha", stack("stub"))
        self.site("bravo", stack("SMTP"))
        self.run_reader()
        self.assertEqual(self.gauge("alpha"), "1")
        self.assertEqual(self.gauge("bravo"), "0")


class ReadFailed(MailReaderTest):
    """The read-failed gauge: 1 when a site could not be judged; on the heartbeat, no tenant."""

    def test_clean_run_is_zero(self) -> None:
        self.site("alpha", stack("stub"))
        self.run_reader()
        self.assertEqual(self.heartbeat_value(reader.FAILED_METRIC), "0")

    def test_missing_site_is_not_a_failure(self) -> None:
        self.site("alpha", None)
        self.run_reader()
        self.assertEqual(self.heartbeat_value(reader.FAILED_METRIC), "0")

    def test_unknown_mail_value_is_one(self) -> None:
        self.site("alpha", stack("smtp"))
        self.run_reader()
        self.assertEqual(self.heartbeat_value(reader.FAILED_METRIC), "1")

    def test_unreadable_stack_is_one_and_heartbeat_still_runs(self) -> None:
        self.site("alpha", "not json")
        self.run_reader()
        self.assertEqual(self.heartbeat_value(reader.FAILED_METRIC), "1")
        self.assertIn(
            reader.HEARTBEAT_METRIC, (self.out / reader.HEARTBEAT_FILE).read_text(encoding="utf-8")
        )


if __name__ == "__main__":
    unittest.main()
