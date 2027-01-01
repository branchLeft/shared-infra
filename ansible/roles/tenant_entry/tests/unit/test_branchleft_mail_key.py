"""Unit tests for the shared mail key module and its root program, `register-all`.

Every spool call is a fake that records its argv and standard input. Placeholders only: the sites
and keys here are made up, and a test checks that no site name reaches the program's output.
"""

import io
import json
import os
import tempfile
import unittest
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import branchleft_mail_key as mk

MODULE = Path(__file__).resolve().parents[2] / "files" / "branchleft_mail_key.py"
KEY = "EXAMPLE-key_0123456789abcdefghijklmnopqrstu"
PROBE = [
    mk.DOCKER, "exec", "-i", mk.SPOOL_CONTAINER, "node", "dist/cli.js", "register", "--key-stdin",
]  # fmt: skip


@dataclass(frozen=True)
class Done:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class FakeSpool:
    """Answers the probe and the register call; records each one with its standard input."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], bytes | None]] = []
        self.refuse_domains: set[str] = set()

    def __call__(self, argv: Sequence[str], stdin: bytes | None) -> Done:
        self.calls.append((list(argv), stdin))
        if list(argv) == PROBE:
            return Done(2, "", "Usage: register <credential-domain>")
        domain = argv[argv.index("register") + 1]
        if domain in self.refuse_domains:
            return Done(3, "", "Refused: this domain is held by another key.")
        return Done(0, f"Registered {domain} (sender: any local part at {domain}).\n")


def site_environment(name: str) -> dict[str, str]:
    domain = f"{name}.sites.publicpress.co.uk"
    return {
        "url": f"https://{domain}",
        "mail__options__auth__user": domain,
        "bulkEmail__mailgun__domain": domain,
    }


def write_stack(root: Path, name: str, environment: dict[str, str], networks: bool = True) -> None:
    service: dict[str, object] = {"environment": environment}
    if networks:
        service["networks"] = ["default"]
    (root / "opt" / name / "compose.yml").write_text(json.dumps({"services": {"ghost-a": service}}))


class RegisterAllTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        for directory in ("entry", "etc", "opt", "metrics"):
            (self.root / directory).mkdir()
        os.chmod(self.root / "entry", 0o700)
        self.layout = mk.Layout(
            str(self.root / "entry"),
            str(self.root / "etc"),
            str(self.root / "opt"),
            str(self.root / "metrics"),
        )
        self.log: list[str] = []

    def run_all(self, spool: mk.Runner) -> tuple[int, str]:
        out = io.StringIO()
        return mk.register_all(self.layout, spool, out, self.log.append), out.getvalue()

    def gauge(self) -> str:
        text = (self.root / "metrics" / mk.METRICS_FILE).read_text()
        return text.splitlines()[-1]

    def add_site(self, name: str, networks: bool = True) -> None:
        (self.root / "entry" / f"{name}.json").write_text('{"uid": 30000, "port": 40000}')
        (self.root / "etc" / f"{name}.env").write_text(f"{mk.KEY_NAME}={KEY}\n")
        (self.root / "opt" / name).mkdir()
        write_stack(self.root, name, site_environment(name), networks)

    def test_the_middle_site_refused_the_others_registered_and_no_name_is_printed(self) -> None:
        for name in ("alpha", "bravo", "charlie"):
            self.add_site(name)
        spool = FakeSpool()
        spool.refuse_domains.add("bravo.sites.publicpress.co.uk")
        out = io.StringIO()
        code = mk.register_all(self.layout, spool, out, self.log.append)
        registered = [a[a.index("register") + 1] for a, _ in spool.calls if "--sender-domain" in a]
        self.assertEqual(
            registered,
            [
                "alpha.sites.publicpress.co.uk",
                "bravo.sites.publicpress.co.uk",
                "charlie.sites.publicpress.co.uk",
            ],
            "every site must be tried, the one refused included",
        )
        self.assertEqual(code, 0, "one refused site must not stop the delivery")
        self.assertEqual(self.log, ["verb=register-all slug=bravo result=refused-spool"])
        self.assertEqual(self.gauge(), "branchleft_site_mail_keys_not_registered 1")
        self.assertIn("written=2", out.getvalue())
        self.assertIn("refused-spool=1", out.getvalue())
        self.assertNotIn("sites.publicpress", out.getvalue(), "no site name may be printed")
        self.assertNotIn(KEY, out.getvalue())

    def test_the_key_is_on_standard_input_only_and_rotate_is_in_no_call(self) -> None:
        self.add_site("alpha")
        spool = FakeSpool()
        out = io.StringIO()
        self.assertEqual(mk.register_all(self.layout, spool, out, self.log.append), 0)
        for argv, _stdin in spool.calls:
            self.assertNotIn(KEY, " ".join(argv), "the key must not be an argument")
            self.assertNotIn("--rotate", argv)
        self.assertEqual(spool.calls[-1][1], (KEY + "\n").encode())
        self.assertNotIn(KEY, out.getvalue())

    def test_a_site_with_no_secrets_file_or_no_mail_is_skipped_without_a_call(self) -> None:
        self.add_site("alpha")
        self.add_site("bravo", networks=False)
        (self.root / "etc" / "alpha.env").unlink()
        spool = FakeSpool()
        out = io.StringIO()
        self.assertEqual(mk.register_all(self.layout, spool, out, self.log.append), 0)
        self.assertEqual(spool.calls, [])
        self.assertIn("skipped-no-secrets=1", out.getvalue())
        self.assertIn("skipped-no-mail=1", out.getvalue())

    def test_a_damaged_stack_file_is_a_failure_and_never_a_site_that_is_not_there(self) -> None:
        damaged = {
            "cut short": '{"services": {',
            "no ghost service": '{"services": {}}',
            "a value that is not text": '{"services": {"ghost-a": {"environment": {"url": 1}}}}',
            "too long": " " * (mk.STACK_LIMIT + 1),
        }
        self.add_site("alpha")
        for name, text in damaged.items():
            with self.subTest(name):
                (self.root / "opt" / "alpha" / "compose.yml").write_text(text)
                spool, out = FakeSpool(), io.StringIO()
                code = mk.register_all(self.layout, spool, out, self.log.append)
                self.assertIn("failed-stack-unreadable=1", out.getvalue())
                self.assertEqual((code, spool.calls), (0, []))
                self.assertEqual(self.gauge()[-2:], " 1", "the alarm must hear of it")

    def test_a_stack_file_longer_than_the_secrets_limit_is_read_whole(self) -> None:
        self.add_site("alpha")
        environment = site_environment("alpha") | {"imageSizes": "x" * mk.SECRETS_LIMIT}
        write_stack(self.root, "alpha", environment)
        out = io.StringIO()
        self.assertEqual(mk.register_all(self.layout, FakeSpool(), out, self.log.append), 0)
        self.assertIn("written=1", out.getvalue())

    def test_a_secrets_file_that_cannot_be_read_is_a_failure(self) -> None:
        self.add_site("alpha")
        secrets = self.root / "etc" / "alpha.env"
        elsewhere = self.root / "elsewhere"
        secrets.rename(elsewhere)
        for name in ("a link", "not text", "too long"):
            with self.subTest(name):
                secrets.unlink(missing_ok=True)
                if name == "a link":
                    secrets.symlink_to(elsewhere)
                else:
                    raw = b"\xff\n" if name == "not text" else b"x" * (mk.SECRETS_LIMIT + 1)
                    secrets.write_bytes(raw)
                spool, out = FakeSpool(), io.StringIO()
                code = mk.register_all(self.layout, spool, out, self.log.append)
                self.assertIn("failed-secrets-unreadable=1", out.getvalue())
                self.assertEqual((code, spool.calls), (0, []))
                self.assertEqual(self.gauge()[-2:], " 1", "the alarm must hear of it")

    def test_a_login_that_differs_from_the_site_name_is_refused_and_nothing_is_called(self) -> None:
        self.add_site("alpha")
        environment = site_environment("alpha")
        environment["mail__options__auth__user"] = "other.sites.publicpress.co.uk"
        write_stack(self.root, "alpha", environment)
        spool = FakeSpool()
        out = io.StringIO()
        self.assertEqual(mk.register_all(self.layout, spool, out, self.log.append), 0)
        self.assertEqual(spool.calls, [])
        self.assertIn("refused-settings=1", out.getvalue())
        self.assertEqual(self.gauge()[-2:], " 1", "the alarm must hear of it")

    def test_an_old_image_is_named_and_register_is_never_called(self) -> None:
        self.add_site("alpha")

        def old_image(argv: Sequence[str], stdin: bytes | None) -> Done:
            return Done(1, "", "Usage: register <credential-domain> --sender-domain <domain>")

        out = io.StringIO()
        self.assertEqual(mk.register_all(self.layout, old_image, out, self.log.append), 1)
        self.assertIn("failed-image-lacks-key-stdin=1", out.getvalue())

    def test_a_key_in_the_wrong_shape_or_twice_is_refused_by_the_key_check(self) -> None:
        self.assertIsNone(mk.key_of(f"{mk.KEY_NAME}=short\n"))
        self.assertIsNone(mk.key_of(f"{mk.KEY_NAME}={KEY}\n{mk.KEY_NAME}={KEY}\n"))
        self.assertEqual(mk.key_of(f"{mk.KEY_NAME}={KEY}\n"), KEY)

    def test_a_spool_that_does_not_answer_is_asked_once_and_stops_the_delivery(self) -> None:
        for name in ("alpha", "bravo", "charlie"):
            self.add_site(name)
        calls: list[Sequence[str]] = []

        def hangs(argv: Sequence[str], stdin: bytes | None) -> Done:
            calls.append(argv)
            raise TimeoutError

        code, out = self.run_all(hangs)
        self.assertEqual((code, len(calls)), (1, 1), "one unanswered call is enough")
        self.assertIn("failed-spool-unreachable=1", out)
        self.assertIn("not-tried=2", out)
        self.assertEqual(self.gauge(), "branchleft_site_mail_keys_not_registered 3")

    def test_the_gauge_goes_back_to_zero_when_every_site_has_its_key(self) -> None:
        self.add_site("alpha")
        spool = FakeSpool()
        spool.refuse_domains.add("alpha.sites.publicpress.co.uk")
        self.run_all(spool)
        spool.refuse_domains.clear()
        self.assertEqual(self.run_all(spool)[0], 0)
        self.assertEqual(self.gauge(), "branchleft_site_mail_keys_not_registered 0")
        mode = (self.root / "metrics" / mk.METRICS_FILE).stat().st_mode & 0o777
        self.assertEqual(mode, 0o644, "the exporter's account must be able to read it")

    def test_a_site_without_a_key_fails_the_run_when_no_alarm_can_be_raised(self) -> None:
        self.add_site("alpha")
        (self.root / "metrics").rmdir()
        spool = FakeSpool()
        self.assertEqual(self.run_all(spool)[0], 0, "nothing to report, nothing to fail")
        spool.refuse_domains.add("alpha.sites.publicpress.co.uk")
        self.assertEqual(self.run_all(spool)[0], 1, "a site without a key must not be silent")

    def test_an_address_that_another_site_has_is_refused_before_the_spool_is_asked(self) -> None:
        self.add_site("bravo")
        self.add_site("alpha")
        write_stack(self.root, "alpha", site_environment("bravo"))
        spool = FakeSpool()
        code, out = self.run_all(spool)
        self.assertIn("refused-address-taken=2", out, "nobody can say which of the two is right")
        self.assertEqual((code, spool.calls), (0, []))

    def test_an_address_held_by_a_site_with_mail_off_is_taken_too(self) -> None:
        self.add_site("bravo", networks=False)
        domain = "bravo.sites.publicpress.co.uk"
        self.assertTrue(mk.taken_by_another(self.layout, "alpha", domain))
        self.assertFalse(mk.taken_by_another(self.layout, "bravo", domain), "not by itself")

    def test_the_program_refuses_a_caller_that_is_not_root(self) -> None:
        err = io.StringIO()
        code = mk.main(["register-all"], geteuid=lambda: 1000, err=err)
        self.assertEqual((code, err.getvalue()), (3, "refused: not-root\n"))

    def test_the_module_file_is_present(self) -> None:
        self.assertTrue(MODULE.is_file())


if __name__ == "__main__":
    unittest.main()
