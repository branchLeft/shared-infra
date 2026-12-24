"""Unit tests for the two database look kinds: a login's check value, and db-t1's CA certificate.

Both kinds read one exact file each and print only a value of one fixed shape. The password file
beside the check value is never readable, and a file that holds anything beside the one certificate
block, or a second block, or a private key, prints a word. The files are made in a temporary folder
and the allowed paths are patched to them, except where a test needs the real paths.
"""

import base64
import re
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import pull_trigger as trigger
from test_pull_trigger_look import PLAY, SCAN_ASSIGNMENT, declaration, refusals_of, with_fact

ROLE = Path(__file__).resolve().parents[2]
ANSIBLE = ROLE.parents[1]
VERIFIER_PATH = "/etc/branchleft/database-logins/tenants-db-dump/verifier"
LOGIN_FIRST_FILE = "/etc/branchleft/database-logins/tenants-db-dump/password"
CA_PATH = "/var/lib/docker/volumes/dbt1_mysql-data/_data/ca.pem"
VERIFIER = "$A$005$" + "Ab3./Zz9" * 2 + "Ab3." + "Q" * 43
VERIFIER_FACT = {
    "issue": 6109,
    "name": "ops1-tenants-db-dump-verifier",
    "playbook": PLAY,
    "kind": "mysql_verifier",
    "path": VERIFIER_PATH,
}
CA_FACT = {
    "issue": 6109,
    "name": "dbt1-database-ca-certificate",
    "playbook": PLAY,
    "kind": "x509_certificate",
    "path": CA_PATH,
}


def der_body(length: int = 120) -> str:
    """Return the base64 body of a stand-in DER sequence, as a single unbroken string."""
    return base64.b64encode(bytes([0x30, 0x82]) + bytes(range(1, length))).decode("ascii")


def pem(body: str) -> str:
    """Return one certificate block, its body in lines of 64 characters."""
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def looker(roots: tuple[str, ...] = ()) -> trigger.Looker:
    """Return a looker whose systemctl is never asked; these kinds run no program."""
    tools = trigger.Tools(systemctl=Path("/bin/false"))
    return trigger.Looker(tools, threading.Event(), roots or ("/",), 60.0)


class PathTests(unittest.TestCase):
    """Each kind names one exact path. Nothing else is accepted, and no refused path is read."""

    def test_each_kind_with_its_exact_path_is_accepted(self) -> None:
        self.assertEqual([], refusals_of(declaration(VERIFIER_FACT)))
        self.assertEqual([], refusals_of(declaration(CA_FACT)))

    def test_the_verifier_path_is_the_one_exact_path(self) -> None:
        self.assertEqual(frozenset({VERIFIER_PATH}), trigger.LOOK_MYSQL_VERIFIER_PATHS)
        self.assertEqual(frozenset({CA_PATH}), trigger.LOOK_X509_CERTIFICATE_PATHS)

    def test_the_password_and_its_neighbours_are_refused_by_path(self) -> None:
        hostile = [
            LOGIN_FIRST_FILE,
            "/etc/branchleft/database-logins/tenants-db-dump/",
            "/etc/branchleft/database-logins/tenants-db-dump",
            "/etc/branchleft/database-logins/tenants-db-dump/verifier.bak",
            "/etc/branchleft/database-logins/tenants-db-dump/*",
            "/etc/branchleft/database-logins/tenants-db-dump/../password",
            VERIFIER_PATH + "\n",
            7,
            ["x"],
        ]
        for path in hostile:
            with self.subTest(path=path):
                fact = with_fact(VERIFIER_FACT, path=path)
                self.assertEqual(["path-not-allowed"], refusals_of(declaration(fact)))

    def test_the_certificate_path_and_its_neighbours_are_refused_by_path(self) -> None:
        hostile = [
            CA_PATH.replace("ca.pem", "server-key.pem"),
            CA_PATH.replace("dbt1_mysql-data", "other_mysql-data"),
            CA_PATH.replace("ca.pem", "*.pem"),
            CA_PATH + "/",
            "/var/lib/docker/volumes/dbt1_mysql-data/_data/",
            7,
        ]
        for path in hostile:
            with self.subTest(path=path):
                fact = with_fact(CA_FACT, path=path)
                self.assertEqual(["path-not-allowed"], refusals_of(declaration(fact)))

    def test_the_real_password_file_is_never_read_by_the_verifier_kind(self) -> None:
        """With the real allowlist the password path is refused before any read happens."""
        self.assertEqual("path-not-allowed", looker()._mysql_verifier(LOGIN_FIRST_FILE))
        self.assertEqual("path-not-allowed", looker()._x509_certificate(LOGIN_FIRST_FILE))


class VerifierTests(unittest.TestCase):
    """The check value prints only when the whole file is one check value and one line end."""

    def setUp(self) -> None:
        """Make a folder for the file the allowlist is patched to."""
        self.root = Path(tempfile.mkdtemp(prefix="dlv-look")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.file = self.root / "verifier"
        patcher = mock.patch.object(
            trigger, "LOOK_MYSQL_VERIFIER_PATHS", frozenset({str(self.file)})
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def result(self) -> str:
        """Return the result word the look gives this file."""
        return looker()._mysql_verifier(str(self.file))

    def test_a_check_value_prints_in_full(self) -> None:
        self.file.write_text(VERIFIER + "\n", encoding="ascii")
        self.assertEqual(VERIFIER, self.result())

    def test_a_check_value_without_a_line_end_prints_too(self) -> None:
        self.file.write_text(VERIFIER, encoding="ascii")
        self.assertEqual(VERIFIER, self.result())

    def test_anything_beside_the_check_value_prints_a_word(self) -> None:
        cases = [
            VERIFIER + "\n\n",
            VERIFIER + " comment\n",
            VERIFIER + "\nsecond line\n",
            "# " + VERIFIER + "\n",
            VERIFIER[:-1] + "\n",
            VERIFIER + "A\n",
            "\r\n".join([VERIFIER]) + "\r\n",
            "",
            "\n",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.file.write_text(text, encoding="ascii")
                self.assertEqual("not-verifier", self.result())

    def test_a_password_shaped_file_prints_a_word_never_the_password(self) -> None:
        password = "Ab3_-" * 8 + "Ab3"
        self.assertEqual(43, len(password))
        self.file.write_text(password + "\n", encoding="ascii")
        self.assertEqual("not-verifier", self.result())

    def test_a_non_ascii_file_prints_a_word(self) -> None:
        self.file.write_bytes(VERIFIER.encode("ascii") + b"\xff\n")
        self.assertEqual("not-verifier", self.result())

    def test_a_missing_file_prints_absent(self) -> None:
        self.assertEqual("absent", self.result())

    def test_a_link_is_not_followed(self) -> None:
        target = self.root / "target"
        target.write_text(VERIFIER + "\n", encoding="ascii")
        self.file.symlink_to(target)
        self.assertEqual("unreadable", self.result())

    def test_an_oversized_file_is_not_read_in_full(self) -> None:
        self.file.write_text("A" * (trigger.LOOK_MAX_VERIFIER_BYTES + 1), encoding="ascii")
        self.assertEqual("too-large", self.result())


class CertificateTests(unittest.TestCase):
    """The base64 body prints only from a file of exactly one certificate block."""

    def setUp(self) -> None:
        """Make a folder for the file the allowlist is patched to."""
        self.root = Path(tempfile.mkdtemp(prefix="dlv-cert")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.file = self.root / "ca.pem"
        patcher = mock.patch.object(
            trigger, "LOOK_X509_CERTIFICATE_PATHS", frozenset({str(self.file)})
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.body = der_body()

    def result(self) -> str:
        """Return the result word the look gives this file."""
        return looker()._x509_certificate(str(self.file))

    def test_one_certificate_prints_its_body_as_one_unbroken_line(self) -> None:
        self.file.write_text(pem(self.body), encoding="ascii")
        self.assertEqual(self.body, self.result())

    def test_a_missing_final_line_end_is_still_one_block(self) -> None:
        self.file.write_text(pem(self.body).rstrip("\n"), encoding="ascii")
        self.assertEqual(self.body, self.result())

    def test_a_second_block_prints_a_word(self) -> None:
        self.file.write_text(pem(self.body) + pem(der_body(80)), encoding="ascii")
        self.assertEqual("not-certificate", self.result())

    def test_a_private_key_after_the_certificate_prints_a_word(self) -> None:
        key = "-----BEGIN PRIVATE KEY-----\n" + self.body + "\n-----END PRIVATE KEY-----\n"
        self.file.write_text(pem(self.body) + key, encoding="ascii")
        self.assertEqual("not-certificate", self.result())

    def test_a_private_key_before_the_certificate_prints_a_word(self) -> None:
        key = "-----BEGIN PRIVATE KEY-----\n" + self.body + "\n-----END PRIVATE KEY-----\n"
        self.file.write_text(key + pem(self.body), encoding="ascii")
        self.assertEqual("not-certificate", self.result())

    def test_text_beside_the_block_prints_a_word(self) -> None:
        good = pem(self.body)
        for text in (
            "note\n" + good,
            good + "note\n",
            good.replace("END", "END x"),
            good.replace("\n-----END", "\n\n-----END"),
            good + "\n\n",
            good.replace("\n", "\r\n"),
            "",
        ):
            with self.subTest(text=text[:40]):
                self.file.write_text(text, encoding="ascii")
                self.assertEqual("not-certificate", self.result())

    def test_a_body_that_is_not_base64_or_not_a_certificate_prints_a_word(self) -> None:
        not_base64 = "-----BEGIN CERTIFICATE-----\n" + "!" * 64 + "\n-----END CERTIFICATE-----\n"
        not_der = pem(base64.b64encode(b"\x31" + b"x" * 90).decode("ascii"))
        for text in (not_base64, not_der):
            with self.subTest(text=text[:40]):
                self.file.write_text(text, encoding="ascii")
                self.assertEqual("not-certificate", self.result())

    def test_a_non_ascii_file_prints_a_word(self) -> None:
        self.file.write_bytes(pem(self.body).encode("ascii") + b"\xc3\xa9")
        self.assertEqual("not-certificate", self.result())

    def test_a_file_over_the_limit_is_not_read_in_full(self) -> None:
        self.file.write_text("A" * (trigger.LOOK_MAX_CERTIFICATE_BYTES + 1), encoding="ascii")
        self.assertEqual("too-large", self.result())

    def test_a_missing_or_linked_file_gives_a_word(self) -> None:
        self.assertEqual("absent", self.result())
        target = self.root / "target.pem"
        target.write_text(pem(self.body), encoding="ascii")
        self.file.symlink_to(target)
        self.assertEqual("unreadable", self.result())


class LineTests(unittest.TestCase):
    """Every line either kind prints has the one shape, and no line matches the plan scan."""

    def run_look(self, fact: dict[str, object]) -> list[str]:
        """Return the lines the look prints for one fact, with its file patched in."""
        return looker().lines(trigger.parse_look(declaration(fact)), PLAY)

    def test_the_lines_of_both_kinds_have_the_one_shape(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="dlv-line")).resolve()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        verifier = root / "verifier"
        cert = root / "ca.pem"
        verifier.write_text(VERIFIER + "\n", encoding="ascii")
        body = der_body()
        cert.write_text(pem(body), encoding="ascii")
        with (
            mock.patch.object(trigger, "LOOK_MYSQL_VERIFIER_PATHS", frozenset({str(verifier)})),
            mock.patch.object(trigger, "LOOK_X509_CERTIFICATE_PATHS", frozenset({str(cert)})),
        ):
            v_line = self.run_look(with_fact(VERIFIER_FACT, path=str(verifier)))[0]
            c_line = self.run_look(with_fact(CA_FACT, path=str(cert)))[0]
        self.assertEqual(
            f"look issue=6109 name=ops1-tenants-db-dump-verifier kind=mysql_verifier "
            f"result={VERIFIER}",
            v_line,
        )
        self.assertEqual(
            f"look issue=6109 name=dbt1-database-ca-certificate kind=x509_certificate "
            f"result={body}",
            c_line,
        )
        for line in (v_line, c_line):
            with self.subTest(line=line[:60]):
                self.assertIsNotNone(trigger.LOOK_LINE.fullmatch(line))
                self.assertIsNone(SCAN_ASSIGNMENT.search(line))

    def test_a_result_outside_the_shape_is_refused_as_a_line_shape(self) -> None:
        self.assertIsNone(
            trigger.LOOK_LINE.fullmatch(
                "look issue=6109 name=x kind=mysql_verifier result=$A$005$short"
            )
        )
        self.assertIsNone(
            trigger.LOOK_LINE.fullmatch(
                "look issue=6109 name=x kind=x509_certificate result=not base64!"
            )
        )


class DeclaredFileTests(unittest.TestCase):
    """The repository's look file names both facts, on the right playbooks, with no refusal."""

    def test_both_facts_are_declared_on_their_playbooks(self) -> None:
        text = (ANSIBLE / "tools" / "look" / "facts.json").read_text(encoding="utf-8")
        parsed = trigger.parse_look(text)
        found = {fact.name: fact for fact in parsed.facts}
        self.assertEqual(
            "ansible/playbooks/ops1.yml", found["ops1-tenants-db-dump-verifier"].playbook
        )
        self.assertEqual(
            trigger.LookKind.MYSQL_VERIFIER, found["ops1-tenants-db-dump-verifier"].kind
        )
        self.assertEqual(
            "ansible/playbooks/dbt1.yml", found["dbt1-database-ca-certificate"].playbook
        )
        self.assertEqual(
            trigger.LookKind.X509_CERTIFICATE, found["dbt1-database-ca-certificate"].kind
        )
        self.assertEqual([], [(r.entry, r.why.value) for r in parsed.refusals])

    def test_the_role_makes_the_verifier_and_the_db_t1_stack_names_the_volume(self) -> None:
        role_vars = (ANSIBLE / "roles" / "db_t1" / "vars" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("db_t1_stack: dbt1", role_vars)
        self.assertTrue(CA_PATH.startswith("/var/lib/docker/volumes/dbt1_mysql-data/_data/"))
        login_vars = ANSIBLE / "roles" / "database_login_values" / "vars" / "main.yml"
        self.assertIn("/etc/branchleft/database-logins", login_vars.read_text(encoding="utf-8"))
        self.assertTrue(
            re.match(r"^/etc/branchleft/database-logins/tenants-db-dump/verifier$", VERIFIER_PATH)
        )


if __name__ == "__main__":
    unittest.main()
