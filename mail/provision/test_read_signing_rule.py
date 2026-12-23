#!/usr/bin/env python3
"""Unit tests for read_signing_rule.py -- no network, no live server.
The JMAP reply is a fake, so no host is contacted.
"""

import contextlib
import http.server
import io
import json
import threading
import unittest
import urllib.error
from unittest import mock

import read_signing_rule as rsr
from provision_collector_submission_credential import (
    COLLECTOR_SENDING_DOMAINS,
    DEFAULT_IS_SENDER_ALLOWED,
    build_is_sender_allowed,
    collector_address,
)
from read_signing_rule import READ_CALLS, ReadError, assert_read_only

FAKE_SECRET = "FAKE-ADMIN-SECRET-7f3a"


def _reply(signing_value, sender_value):
    """A fake reply holding one singleton per read."""
    signing = {"list": [{"id": "singleton", "dkimSignDomain": signing_value}]}
    sender = {"list": [{"id": "singleton", "isSenderAllowed": sender_value}]}
    return [
        ["x:SenderAuth/get", signing, "signing"],
        ["x:MtaStageMail/get", sender, "sender"],
    ]


def _shipped_reply():
    return _reply(rsr.SHIPPED_SIGNING_RULE, rsr.SHIPPED_SENDER_RULE)


def _run(reply, secret=FAKE_SECRET):
    """Runs main() against a fake reply. Returns (exit code, stdout, stderr)."""
    if isinstance(reply, BaseException):

        def jmap(auth, calls):
            raise reply

    else:

        def jmap(auth, calls):
            assert calls == READ_CALLS
            return reply

    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch.object(rsr, "_load_credentials", return_value=("admin", secret)),
        mock.patch.object(rsr, "_jmap", jmap),
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
    ):
        code = rsr.main()
    # No address may ever reach stdout, whatever the rule held.
    if "@" in out.getvalue():
        raise AssertionError("an @ reached stdout")
    return code, out.getvalue(), err.getvalue()


def _with_sign_branches(branches, else_="false"):
    return {"else": else_, "match": dict(enumerate_branches(branches))}


def enumerate_branches(branches):
    for index, (condition, outcome) in enumerate(branches):
        yield str(index), {"if": condition, "then": outcome}


class ShippedAndCollectorTests(unittest.TestCase):
    def test_shipped_rules_print_exactly_two_lines(self):
        code, out, err = _run(_shipped_reply())
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "signing rule: shipped\nsender rule: shipped\n")

    def test_collector_sender_rule_prints_the_ours_line(self):
        ours = build_is_sender_allowed(collector_address(), COLLECTOR_SENDING_DOMAINS)
        code, out, err = _run(_reply(rsr.SHIPPED_SIGNING_RULE, ours))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "signing rule: shipped\nsender rule: ours (trypublicpress.co.uk only)\n",
        )

    def test_copy_of_sender_rule_equals_the_provisioning_module(self):
        self.assertEqual(rsr.SHIPPED_SENDER_RULE, DEFAULT_IS_SENDER_ALLOWED)

    def test_copy_of_collector_rule_equals_what_the_module_builds(self):
        built = build_is_sender_allowed(collector_address(), COLLECTOR_SENDING_DOMAINS)
        self.assertEqual(rsr.OUR_SENDER_RULE, built)

    def test_null_signing_rule_is_printed_as_not_set(self):
        code, out, _ = _run(_reply(None, rsr.SHIPPED_SENDER_RULE))
        self.assertEqual(code, 0)
        self.assertEqual(
            out.splitlines(),
            [
                "signing rule: not shipped",
                "signing rule else: (not set)",
                "sender rule: shipped",
            ],
        )


class BranchTests(unittest.TestCase):
    def test_one_extra_branch_is_printed_in_order(self):
        extra = _with_sign_branches(
            [
                (
                    "authenticated_as == 'collector@trypublicpress.co.uk'",
                    "sender_domain",
                ),
                (
                    "is_local_domain(sender_domain) && !is_empty(authenticated_as)",
                    "sender_domain",
                ),
            ]
        )
        code, out, err = _run(_reply(extra, rsr.SHIPPED_SENDER_RULE))
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out.splitlines(),
            [
                "signing rule: not shipped",
                "signing rule branch: if authenticated_as == '<our collector>' then sender_domain",
                "signing rule branch: if is_local_domain(sender_domain) && !is_empty(authenticated_as) then sender_domain",
                "signing rule else: false",
                "sender rule: shipped",
            ],
        )


class AddressTests(unittest.TestCase):
    def _printed(self, condition):
        extra = _with_sign_branches([(condition, "sender_domain")])
        _, out, _ = _run(_reply(extra, rsr.SHIPPED_SENDER_RULE))
        return out.splitlines()[1]

    def test_unknown_account_is_replaced_by_an_account(self):
        self.assertEqual(
            self._printed("authenticated_as == 'rob@branchleft.co.uk'"),
            "signing rule branch: if authenticated_as == '<an account>' then sender_domain",
        )

    def test_lookalike_of_the_collector_is_not_our_collector(self):
        self.assertEqual(
            self._printed("authenticated_as == 'xcollector@trypublicpress.co.uk'"),
            "signing rule branch: if authenticated_as == '<an account>' then sender_domain",
        )

    def test_two_accounts_in_one_expression_are_both_replaced(self):
        self.assertEqual(
            self._printed(
                "authenticated_as == 'a@x.test' || authenticated_as == 'collector@trypublicpress.co.uk'"
            ),
            "signing rule branch: if authenticated_as == '<an account>' || "
            "authenticated_as == '<our collector>' then sender_domain",
        )

    def test_quoted_address_the_replacement_misses_is_not_printable(self):
        self.assertEqual(
            self._printed('authenticated_as == "odd name"@branchleft.co.uk'),
            "signing rule branch: if (not printable) then sender_domain",
        )

    def test_odd_address_leaves_nothing_of_itself(self):
        for odd in (
            "'first%last@x.test'",
            "'first last@x.test'",
            "\"o'brien@x.test\"",
            "'o'brien@x.test'",
            "'rob@x_y.test'",
            "rob@x.test",
        ):
            with self.subTest(odd=odd):
                self.assertEqual(
                    self._printed(f"authenticated_as == {odd}"),
                    "signing rule branch: if (not printable) then sender_domain",
                )

    def test_bare_at_sign_is_not_printable(self):
        self.assertEqual(
            self._printed("authenticated_as == 'rob@'"),
            "signing rule branch: if (not printable) then sender_domain",
        )

    def test_non_ascii_expression_is_not_printable(self):
        self.assertEqual(
            self._printed("authenticated_as == 'naïve'"),
            "signing rule branch: if (not printable) then sender_domain",
        )

    def test_expression_over_500_characters_is_not_printable(self):
        self.assertEqual(
            self._printed("x" * 501),
            "signing rule branch: if (not printable) then sender_domain",
        )

    def test_expression_of_500_characters_is_printed(self):
        self.assertEqual(
            self._printed("x" * 500),
            "signing rule branch: if " + "x" * 500 + " then sender_domain",
        )


class ErrorAndRequestTests(unittest.TestCase):
    def test_missing_singleton_is_refused(self):
        reply = [
            ["x:SenderAuth/get", {"list": []}, "signing"],
            ["x:MtaStageMail/get", {"list": [{"id": "singleton", "isSenderAllowed": rsr.SHIPPED_SENDER_RULE}]}, "sender"],
        ]
        code, out, err = _run(reply)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(
            err,
            "read_signing_rule: the Stalwart API returned no singleton for SenderAuth\n",
        )

    def test_property_the_server_leaves_out_is_a_failure_not_a_rule(self):
        reply = _shipped_reply()
        del reply[0][1]["list"][0]["dkimSignDomain"]
        code, out, err = _run(reply)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(
            err, "read_signing_rule: the Stalwart API did not return dkimSignDomain\n"
        )

    def test_error_response_prints_one_line_and_exits_1(self):
        reply = [["error", {"type": "forbidden"}, "signing"]]
        code, out, err = _run(reply)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(
            err, "read_signing_rule: the Stalwart API refused the read (forbidden)\n"
        )

    def test_error_in_the_servers_own_words_is_unknown(self):
        code, out, err = _run([["error", {"type": FAKE_SECRET}, "signing"]])
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(
            err, "read_signing_rule: the Stalwart API refused the read (unknown)\n"
        )

    def test_credential_in_an_answer_prints_nothing(self):
        for held in (FAKE_SECRET, rsr._token(("admin", FAKE_SECRET))):
            with self.subTest(held=held):
                code, out, err = _run(_reply(f"x {held}", rsr.SHIPPED_SENDER_RULE))
                self.assertEqual((code, out), (1, ""))
                self.assertEqual(
                    err,
                    "read_signing_rule: the answer held the admin credential, nothing printed\n",
                )

    def test_redirect_is_not_followed(self):
        seen = []

        class Redirect(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                seen.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/elsewhere")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        with mock.patch.object(rsr, "BASE_URL", base):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                rsr._jmap(("admin", FAKE_SECRET), READ_CALLS)
        caught.exception.close()
        self.assertEqual(caught.exception.code, 302)
        self.assertEqual(seen, ["/jmap"])

    def test_unexpected_exception_text_is_not_printed(self):
        code, out, err = _run(
            RuntimeError(f"boom {FAKE_SECRET} http://admin:{FAKE_SECRET}@127.0.0.1:8080")
        )
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(
            err, "read_signing_rule: unexpected RuntimeError, nothing printed\n"
        )

    def test_unreachable_api_prints_fixed_reason(self):
        code, _, err = _run(urllib.error.URLError("connection refused"))
        self.assertEqual(code, 1)
        self.assertEqual(
            err, "read_signing_rule: could not reach the Stalwart API on loopback\n"
        )

    def test_request_list_holds_exactly_these_two_reads(self):
        self.assertEqual(
            [(call[0], call[1], call[2]) for call in READ_CALLS],
            [
                (
                    "x:SenderAuth/get",
                    {"ids": ["singleton"], "properties": ["dkimSignDomain"]},
                    "signing",
                ),
                (
                    "x:MtaStageMail/get",
                    {"ids": ["singleton"], "properties": ["isSenderAllowed"]},
                    "sender",
                ),
            ],
        )

    def test_read_calls_are_all_gets_and_write_methods_are_refused(self):
        assert_read_only(READ_CALLS)
        for method in ("x:SenderAuth/set", "x:MtaStageMail/set"):
            with self.subTest(method=method):
                with self.assertRaises(ReadError):
                    assert_read_only([[method, {}, "c"]])

    def test_request_is_one_call_to_the_loopback_api(self):
        resp = mock.MagicMock()
        resp.__enter__.return_value.read.return_value = json.dumps(
            {"methodResponses": _shipped_reply()}
        ).encode()
        opener = mock.MagicMock()
        opener.open.return_value = resp
        with mock.patch.object(rsr, "_build_opener", return_value=opener):
            responses = rsr._jmap(("admin", FAKE_SECRET), READ_CALLS)
        self.assertEqual(opener.open.call_count, 1)
        self.assertEqual(opener.open.call_args[0][0].full_url, "http://127.0.0.1:8080/jmap")
        self.assertEqual(len(responses), 2)


if __name__ == "__main__":
    unittest.main()
