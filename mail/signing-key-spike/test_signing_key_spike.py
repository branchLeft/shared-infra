"""Unit tests for signing_key_spike.py: no Docker, no network. Run with
python3 -m unittest discover -s mail/signing-key-spike -p 'test_*.py' -v
"""

from __future__ import annotations

import base64
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

import signing_key_spike as s

HERE = Path(__file__).resolve().parent


def _openssl_key(directory: str) -> tuple[bytes, tuple[int, int]]:
    """A fresh 2048-bit RSA key made with openssl; returns (private PEM, (n, e))."""
    pem = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        capture_output=True, check=True,
    ).stdout  # fmt: skip
    return pem, s.pem_public_key(pem)


def _sign_with_openssl(pem: bytes, data: bytes, directory: str) -> bytes:
    """An RSA-SHA256 PKCS#1 v1.5 signature made by openssl, independent of the verifier under test."""
    key_path = os.path.join(directory, "k.pem")
    data_path = os.path.join(directory, "d.bin")
    Path(key_path).write_bytes(pem)
    Path(data_path).write_bytes(data)
    return subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path, data_path],
        capture_output=True, check=True,
    ).stdout  # fmt: skip


def _signed_message(pem: bytes, directory: str, body: str = "A plain test message.\r\n") -> str:
    """A message signed as the lab expects a DKIM signature to look (relaxed/relaxed, d=SITES, s=SELECTOR)."""
    headers = (
        f"From: hello@{s.SITES}\r\nTo: {s.RCPT}\r\nSubject: signing-key-spike\r\n"
        "Date: Mon, 21 Dec 2026 10:00:00 +0000\r\nMessage-ID: <t1@sites.example.test>"
    )
    bh = base64.b64encode(hashlib.sha256(s.relaxed_body(body)).digest()).decode()
    sig_tail = f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={s.SITES}; s={s.SELECTOR}; h=From:To:Subject:Date:Message-ID; bh={bh}; b="
    fields = [
        s.relaxed_header("From", f" hello@{s.SITES}"),
        s.relaxed_header("To", f" {s.RCPT}"),
        s.relaxed_header("Subject", " signing-key-spike"),
        s.relaxed_header("Date", " Mon, 21 Dec 2026 10:00:00 +0000"),
        s.relaxed_header("Message-ID", " <t1@sites.example.test>"),
    ]
    signed_input = "".join(f + "\r\n" for f in fields) + s.relaxed_header("DKIM-Signature", " " + sig_tail)
    signature = base64.b64encode(_sign_with_openssl(pem, signed_input.encode("latin-1"), directory)).decode()
    return headers + "\r\nDKIM-Signature: " + sig_tail + signature + "\r\n\r\n" + body


class CanonicalisationTests(unittest.TestCase):
    def test_relaxed_body_matches_rfc6376_example(self) -> None:
        # RFC 6376 section 3.4.5: " C \r\nD \t E\r\n\r\n\r\n" canonicalises to " C\r\nD E\r\n".
        self.assertEqual(s.relaxed_body(" C \r\nD \t E\r\n\r\n\r\n"), b" C\r\nD E\r\n")

    def test_empty_body_is_one_crlf(self) -> None:
        self.assertEqual(s.relaxed_body(""), b"\r\n")

    def test_relaxed_header_lowercases_name_and_collapses_whitespace(self) -> None:
        self.assertEqual(s.relaxed_header("Subject", "  a \t b  "), "subject:a b")

    def test_relaxed_header_unfolds(self) -> None:
        self.assertEqual(s.relaxed_header("To", " x,\r\n\ty"), "to:x, y")


class ParsingTests(unittest.TestCase):
    def test_pinned_image_is_read_from_compose(self) -> None:
        text = (HERE.parent / "provision" / "docker-compose.yml").read_text(encoding="utf-8")
        image = s.pinned_stalwart_image(text)
        self.assertTrue(image.startswith("stalwartlabs/stalwart:v0.16.17@sha256:"))

    def test_pinned_image_refuses_when_absent(self) -> None:
        with self.assertRaises(s.RefusedError):
            s.pinned_stalwart_image("services:\n  x:\n    image: nginx:1\n")

    def test_parse_tags_removes_folding_inside_values(self) -> None:
        self.assertEqual(s.parse_tags(" a=rsa-sha256; b=AB\r\n CD; d=x.test")["b"], "ABCD")

    def test_split_message_separates_headers_and_body(self) -> None:
        headers, body = s.split_message("From: a@b\r\nSubject: x\r\n y\r\n\r\nbody\r\n")
        self.assertEqual([name for name, _ in headers], ["From", "Subject"])
        self.assertEqual(body, "body\r\n")

    def test_split_message_refuses_without_blank_line(self) -> None:
        with self.assertRaises(ValueError):
            s.split_message("From: a@b\r\n")

    def test_parse_rsa_spki_reads_modulus_and_exponent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            pem, (n, e) = _openssl_key(directory)
            self.assertEqual(e, 65537)
            self.assertEqual(n.bit_length(), 2048)
            self.assertEqual(s.pem_public_key(pem), (n, e))


class VerifierTests(unittest.TestCase):
    """The verifier must accept a good signature and refuse a changed byte."""

    _dir: tempfile.TemporaryDirectory[str]
    pem: bytes
    key: tuple[int, int]

    @classmethod
    def setUpClass(cls) -> None:
        cls._dir = tempfile.TemporaryDirectory()
        cls.pem, cls.key = _openssl_key(cls._dir.name)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._dir.cleanup()

    def test_good_signature_passes(self) -> None:
        raw = _signed_message(self.pem, self._dir.name)
        results = s.verify_signature(raw, self.key, s.SITES, s.SELECTOR)
        self.assertEqual([r.status for r in results], ["PASS"])

    def test_one_changed_body_byte_is_refused(self) -> None:
        raw = _signed_message(self.pem, self._dir.name)
        changed = raw.replace("A plain test message.", "A plain test messagE.")
        results = s.verify_signature(changed, self.key, s.SITES, s.SELECTOR)
        self.assertEqual([r.status for r in results], ["FAIL"])
        self.assertIn("body hash", results[0].reason)

    def test_one_changed_signed_header_byte_is_refused(self) -> None:
        raw = _signed_message(self.pem, self._dir.name)
        changed = raw.replace("Subject: signing-key-spike", "Subject: signing-key-spikE")
        results = s.verify_signature(changed, self.key, s.SITES, s.SELECTOR)
        self.assertEqual([r.status for r in results], ["FAIL"])
        self.assertIn("RSA signature", results[0].reason)

    def test_unsigned_message_reports_no_signature(self) -> None:
        self.assertEqual(s.verify_signature("From: a@b\r\n\r\nx\r\n", self.key, s.SITES, s.SELECTOR), [])

    def test_signature_for_another_domain_is_not_checked(self) -> None:
        raw = _signed_message(self.pem, self._dir.name).replace(f"d={s.SITES}", "d=other.test")
        results = s.verify_signature(raw, self.key, s.SITES, s.SELECTOR)
        self.assertEqual([r.status for r in results], ["NOT CHECKED"])


class RuleTests(unittest.TestCase):
    def test_sender_rule_is_one_expression_for_the_whole_sites_subtree(self) -> None:
        self.assertIn("ends_with(sender_domain, '.sites.example.test')", s.SENDER_RULE)

    def test_sender_rule_is_set_only_for_the_submission_account(self) -> None:
        rule = s.stage_mail_is_sender_allowed(s.SUBMIT_USER, s.SENDER_RULE)
        self.assertEqual(rule["match"]["0"]["if"], f"authenticated_as == '{s.SUBMIT_USER}'")
        self.assertEqual(rule["else"], s.SENDER_RULE_SHIPPED)

    def test_must_match_sender_is_off_for_the_submission_account_only(self) -> None:
        rule = s.stage_auth_must_match_sender(s.SUBMIT_USER)
        self.assertEqual(rule["match"]["0"]["then"], "false")
        self.assertEqual(rule["else"], "true")

    def test_relay_route_points_at_the_sink(self) -> None:
        self.assertEqual(s.relay_route()["address"], s.SINK_IP)

    def test_app_password_may_only_authenticate_and_send(self) -> None:
        perms = s.app_password_create("x")["permissions"]
        self.assertEqual(perms["@type"], "Replace")
        self.assertEqual(set(perms["permissions"]), {"authenticate", "emailSend"})

    def test_case_list_covers_control_a_b_refusals_and_c(self) -> None:
        self.assertEqual(sum(1 for c in s.CASES if not c.expect_accepted), 3)
        self.assertTrue(any(c.mail_from == f"hello@alice.{s.SITES}" for c in s.CASES))


class GuardTests(unittest.TestCase):
    def test_refuses_docker_host_override(self) -> None:
        with self.assertRaises(s.RefusedError):
            s.check_docker_target({"DOCKER_HOST": "tcp://x:2375"}, "unix:///var/run/docker.sock")

    def test_refuses_remote_endpoint(self) -> None:
        with self.assertRaises(s.RefusedError):
            s.check_docker_target({}, "tcp://10.0.0.1:2375")

    def test_accepts_local_desktop_socket(self) -> None:
        s.check_docker_target({}, "unix:///Users/x/.docker/run/docker.sock")

    def test_refuses_low_disk(self) -> None:
        with self.assertRaises(s.RefusedError):
            s.check_disk("/", 10**9)

    def test_live_run_needs_the_environment_switch(self) -> None:
        if os.environ.get("SIGNSPIKE_DOCKER") == "1":
            self.skipTest("the switch is on; the live run is not this test's job")
        self.assertEqual(s.run_live("openssl"), 2)


class JudgementTests(unittest.TestCase):
    def test_refused_case_shows_the_servers_reply(self) -> None:
        line = s.judge_case(False, "550 5.7.1 Sender address not allowed.", [])
        self.assertEqual(line, "refused: 550 5.7.1 Sender address not allowed.")

    def test_unsigned_accepted_case_says_so(self) -> None:
        self.assertEqual(s.judge_case(True, "250 accepted", []), "accepted; no DKIM-Signature header")

    def test_bootstrap_password_is_read_from_log(self) -> None:
        self.assertEqual(s.parse_bootstrap_password("x\n   password: abc123\n"), "abc123")


class SignDomainRuleTests(unittest.TestCase):
    SHIPPED: dict[str, Any] = {
        "match": {"0": {"if": "is_local_domain(sender_domain) && !is_empty(authenticated_as)", "then": "sender_domain"}},
        "else": "false",
    }

    def test_sites_rule_comes_first_and_keeps_the_shipped_branch(self) -> None:
        rule = s.sign_domain_rule(self.SHIPPED)
        self.assertEqual(rule["match"]["0"]["then"], f"'{s.SITES}'")
        self.assertIn(f"authenticated_as == '{s.SUBMIT_USER}'", rule["match"]["0"]["if"])
        self.assertEqual(rule["match"]["1"], self.SHIPPED["match"]["0"])
        self.assertEqual(rule["else"], "false")

    def test_rule_covers_the_domain_and_only_its_sub_names(self) -> None:
        condition = s.sign_domain_rule(self.SHIPPED)["match"]["0"]["if"]
        self.assertIn(f"sender_domain == '{s.SITES}'", condition)
        self.assertIn(f"ends_with(sender_domain, '.{s.SITES}')", condition)


class MessageIdTests(unittest.TestCase):
    def test_message_id_is_read_without_brackets(self) -> None:
        text, message_id = s.build_message(f"hello@{s.SITES}", "Mon, 21 Dec 2026 10:00:00 +0000")
        self.assertEqual(s.message_id_of(text), message_id)


if __name__ == "__main__":
    unittest.main()
