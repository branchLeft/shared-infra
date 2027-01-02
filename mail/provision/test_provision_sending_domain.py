#!/usr/bin/env python3
"""Unit tests for provision_sending_domain.py -- no network, no live server.
The reconcile tests run against an in-memory stand-in for Stalwart's registry
that applies the script's own /set calls, so a second run is checked against real state.
"""
import base64
import contextlib
import copy
import hashlib
import io
import itertools
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
from unittest import mock

import provision_sending_domain as psd
from provision_sending_domain import (
    DMARC_VALUE,
    KEY_TYPE,
    Plan,
    Refused,
    build_set_calls,
    dns_records,
    find_key,
    format_zone,
    plan_sending_domain,
    validate_domain,
    validate_selector,
)

FAKE_PEM = "-----BEGIN " + "PRIVATE KEY-----\nNOT-A-REAL-KEY-MARKER\n-----END PRIVATE KEY-----\n"


def _domain(domain_id, name, management="Manual"):
    return {"id": domain_id, "name": name, "dkimManagement": {"@type": management}}


def _key(key_id, domain_id, selector, stage="active", key_type=KEY_TYPE, public_key="PUBKEY"):
    return {
        "id": key_id,
        "domainId": domain_id,
        "selector": selector,
        "stage": stage,
        "@type": key_type,
        "publicKey": public_key,
        "privateKey": {"@type": "Text", "secret": "****"},
    }


def _fake_spki_b64(seed: str) -> str:
    """A well-formed 2048-bit RSA public key, as Stalwart returns one: the fake's keys must convert."""
    modulus = bytearray(hashlib.sha256(seed.encode()).digest() * 8)
    modulus[0] |= 0x80
    return base64.b64encode(psd.RSA_SPKI_HEAD + bytes(modulus) + psd.RSA_SPKI_TAIL).decode("ascii")


class FakeStalwart:
    """Applies x:Domain/set and x:DkimSignature/set creates to in-memory
    lists, resolving `#creation-id` references the way the server does, and
    records every method call so a test can see exactly what was written."""

    def __init__(self, domains=None, keys=None):
        self.domains = copy.deepcopy(domains or [])
        self.keys = copy.deepcopy(keys or [])
        self.calls = []
        self._next = itertools.count(100)

    def writes(self):
        return [c for c in self.calls if c[0].endswith("/set")]

    def __call__(self, auth, calls):
        created_ids = {}
        responses = []
        for method, args, call_id in calls:
            self.calls.append((method, copy.deepcopy(args)))
            if method == "x:Domain/get":
                responses.append([method, {"list": copy.deepcopy(self.domains)}, call_id])
            elif method == "x:DkimSignature/get":
                redacted = [{**k, "privateKey": {"@type": "Text", "secret": "****"}} for k in self.keys]
                responses.append([method, {"list": redacted}, call_id])
            elif method == "x:Domain/set":
                created = {}
                for cid, obj in args.get("create", {}).items():
                    new_id = f"d{next(self._next)}"
                    self.domains.append({"id": new_id, **obj})
                    created_ids[cid] = new_id
                    created[cid] = {"id": new_id}
                responses.append([method, {"created": created}, call_id])
            elif method == "x:DkimSignature/set":
                created = {}
                for cid, obj in args.get("create", {}).items():
                    domain_id = obj["domainId"]
                    if domain_id.startswith("#"):
                        domain_id = created_ids[domain_id[1:]]
                    new_id = f"k{next(self._next)}"
                    self.keys.append(
                        {
                            "id": new_id,
                            "domainId": domain_id,
                            "selector": obj["selector"],
                            "stage": "active",
                            "@type": obj["@type"],
                            "publicKey": _fake_spki_b64(new_id),
                        }
                    )
                    created[cid] = {"id": new_id}
                responses.append([method, {"created": created}, call_id])
            else:
                raise AssertionError(f"unexpected method {method}")
        return responses


@contextlib.contextmanager
def _against(fake, pem=FAKE_PEM):
    with mock.patch.object(psd, "_jmap", fake), mock.patch.object(
        psd, "_load_credentials", return_value=("admin", "x")
    ), mock.patch.object(psd, "generate_private_key", return_value=pem) as gen:
        yield gen


class PlanTests(unittest.TestCase):
    def test_absent_domain_is_planned_for_creation_with_a_key(self):
        plan = plan_sending_domain("demo.example", "bl", [_domain("a", "other.example")], [])
        self.assertEqual(plan, Plan(create_domain=True, create_key=True, domain_id=None))
        self.assertFalse(plan.is_noop)

    def test_present_domain_with_active_key_is_a_noop(self):
        plan = plan_sending_domain(
            "demo.example", "bl", [_domain("a", "demo.example")], [_key("k", "a", "bl")]
        )
        self.assertTrue(plan.is_noop)
        self.assertEqual(plan.domain_id, "a")

    def test_noop_ignores_the_domain_management_mode(self):
        # A key under our selector is ours whatever the domain's mode says.
        plan = plan_sending_domain(
            "demo.example", "bl", [_domain("a", "demo.example", "Automatic")], [_key("k", "a", "bl")]
        )
        self.assertTrue(plan.is_noop)

    def test_manual_domain_without_a_key_resumes_with_only_the_key(self):
        plan = plan_sending_domain("demo.example", "bl", [_domain("a", "demo.example")], [])
        self.assertEqual(plan, Plan(create_domain=False, create_key=True, domain_id="a"))

    def test_other_domains_keys_do_not_count(self):
        plan = plan_sending_domain(
            "demo.example",
            "bl",
            [_domain("a", "demo.example"), _domain("b", "main.example", "Automatic")],
            [_key("k1", "b", "bl"), _key("k2", "b", "v1-rsa-20260101")],
        )
        self.assertEqual(plan, Plan(create_domain=False, create_key=True, domain_id="a"))

    def test_domain_with_keys_under_other_selectors_is_refused(self):
        with self.assertRaisesRegex(Refused, "other selectors .*v1-ed25519.*v1-rsa"):
            plan_sending_domain(
                "main.example",
                "bl",
                [_domain("a", "main.example", "Automatic")],
                [_key("k1", "a", "v1-rsa-20260810"), _key("k2", "a", "v1-ed25519-20260810")],
            )

    def test_automatic_domain_without_keys_is_refused(self):
        with self.assertRaisesRegex(Refused, "dkimManagement 'Automatic'"):
            plan_sending_domain("demo.example", "bl", [_domain("a", "demo.example", "Automatic")], [])

    def test_domain_with_no_management_field_is_refused(self):
        with self.assertRaisesRegex(Refused, "dkimManagement None"):
            plan_sending_domain("demo.example", "bl", [{"id": "a", "name": "demo.example"}], [])

    def test_inactive_key_under_our_selector_is_refused_not_replaced(self):
        for stage in ("retiring", "retired", "pending"):
            with self.subTest(stage=stage), self.assertRaisesRegex(Refused, f"stage '{stage}'"):
                plan_sending_domain(
                    "demo.example", "bl", [_domain("a", "demo.example")], [_key("k", "a", "bl", stage)]
                )


class NeverTouchesExistingKeysTests(unittest.TestCase):
    """Over every combination of an existing domain's management mode and
    keys, the planner either refuses or produces calls that only create --
    and never a key for a domain that already has one."""

    def test_every_existing_state_is_refused_noop_or_create_only(self):
        modes = ("Manual", "Automatic", None)
        key_sets = (
            [],
            [_key("k1", "a", "bl")],
            [_key("k1", "a", "bl", "retired")],
            [_key("k1", "a", "other")],
            [_key("k1", "a", "bl"), _key("k2", "a", "other")],
        )
        for mode, keys in itertools.product(modes, key_sets):
            domain = {"id": "a", "name": "demo.example"}
            if mode is not None:
                domain["dkimManagement"] = {"@type": mode}
            with self.subTest(mode=mode, keys=[(k["selector"], k["stage"]) for k in keys]):
                try:
                    plan = plan_sending_domain("demo.example", "bl", [domain], keys)
                except Refused:
                    continue
                self.assertFalse(plan.create_domain)
                calls = build_set_calls("demo.example", "bl", plan, FAKE_PEM)
                for method, args, _ in calls:
                    self.assertEqual(set(args), {"create"}, "only creates are ever planned")
                    self.assertEqual(method, "x:DkimSignature/set")
                if plan.create_key:
                    self.assertEqual(keys, [], "a key is only added to a domain with none")


class BuildSetCallsTests(unittest.TestCase):
    def test_new_domain_and_key_go_in_one_request_linked_by_creation_id(self):
        calls = build_set_calls("demo.example", "bl", Plan(True, True, None), FAKE_PEM)
        self.assertEqual([c[0] for c in calls], ["x:Domain/set", "x:DkimSignature/set"])
        domain = calls[0][1]["create"]["domain"]
        self.assertEqual(domain, {"name": "demo.example", "dkimManagement": {"@type": "Manual"}})
        key = calls[1][1]["create"]["key"]
        self.assertEqual(key["domainId"], "#domain")
        self.assertEqual(key["@type"], "Dkim1RsaSha256")
        self.assertEqual(key["selector"], "bl")
        self.assertEqual(key["privateKey"], {"@type": "Text", "secret": FAKE_PEM})

    def test_resume_targets_the_existing_domain_id(self):
        calls = build_set_calls("demo.example", "bl", Plan(False, True, "a"), FAKE_PEM)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1]["create"]["key"]["domainId"], "a")

    def test_noop_plan_builds_nothing(self):
        self.assertEqual(build_set_calls("demo.example", "bl", Plan(False, False, "a"), FAKE_PEM), [])


class ReconcileTests(unittest.TestCase):
    def test_first_run_creates_second_run_writes_nothing_and_keeps_the_key(self):
        fake = FakeStalwart(domains=[_domain("main", "main.example", "Automatic")],
                            keys=[_key("m1", "main", "v1-rsa-20260810")])
        with _against(fake) as gen:
            plan, first = psd.reconcile("demo.example", "bl", dkim_only=False)
            self.assertFalse(plan.is_noop)
            self.assertEqual(gen.call_count, 1)
            state_after_first = (copy.deepcopy(fake.domains), copy.deepcopy(fake.keys))
            writes_after_first = len(fake.writes())

            plan2, second = psd.reconcile("demo.example", "bl", dkim_only=False)

        self.assertTrue(plan2.is_noop)
        self.assertEqual(gen.call_count, 1, "no key generated on the second run")
        self.assertEqual(len(fake.writes()), writes_after_first, "second run made a /set call")
        self.assertEqual((fake.domains, fake.keys), state_after_first)
        self.assertEqual(first, second, "the published record changed between runs")
        self.assertEqual(len([k for k in fake.keys if k["domainId"] != "main"]), 1)

    def test_first_run_leaves_every_other_domains_keys_alone(self):
        main_keys = [_key("m1", "main", "v1-rsa-20260810"), _key("m2", "main", "v1-ed25519-20260810")]
        fake = FakeStalwart(domains=[_domain("main", "main.example", "Automatic")], keys=main_keys)
        with _against(fake):
            psd.reconcile("demo.example", "bl", dkim_only=False)
        self.assertEqual([k for k in fake.keys if k["domainId"] == "main"], main_keys)

    def test_resume_after_a_half_finished_run(self):
        fake = FakeStalwart(domains=[_domain("a", "demo.example")])
        with _against(fake):
            plan, records = psd.reconcile("demo.example", "bl", dkim_only=True)
        self.assertFalse(plan.is_noop)
        self.assertEqual(len(fake.domains), 1)
        self.assertEqual([k["domainId"] for k in fake.keys], ["a"])
        self.assertEqual(records[0]["name"], "bl._domainkey.demo.example")

    def test_refusal_writes_nothing_and_generates_no_key(self):
        fake = FakeStalwart(domains=[_domain("a", "main.example", "Automatic")], keys=[_key("k", "a", "v1")])
        with _against(fake) as gen, self.assertRaises(Refused):
            psd.reconcile("main.example", "bl", dkim_only=False)
        self.assertEqual(fake.writes(), [])
        gen.assert_not_called()

    def test_a_tenant_domain_is_the_same_call(self):
        fake = FakeStalwart()
        with _against(fake):
            psd.reconcile("demo.example", "bl", dkim_only=False)
            plan, records = psd.reconcile("tenant.example", "bl", dkim_only=True)
        self.assertFalse(plan.is_noop)
        self.assertEqual([r["type"] for r in records], ["TXT"])
        self.assertEqual(sorted(d["name"] for d in fake.domains), ["demo.example", "tenant.example"])
        self.assertEqual(len({k["publicKey"] for k in fake.keys}), 2, "each domain has its own key")


class OwnDomainTests(unittest.TestCase):
    """A customer's own domain: mx1 holds a key under send.<domain> and never the apex,
    so mx1 never routes or accepts mail for the customer's mailboxes."""

    def _run(self, argv, fake):
        out, err = io.StringIO(), io.StringIO()
        with _against(fake), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = psd.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_signing_name_is_the_label_beneath_the_customers_domain(self):
        self.assertEqual(psd.own_domain_signing_name("paper.example"), "send.paper.example")

    def test_own_domain_creates_only_the_send_name_and_never_the_apex(self):
        fake = FakeStalwart()
        code, out, _ = self._run(["paper.example", "--own-domain"], fake)
        self.assertEqual(code, 0)
        self.assertEqual([d["name"] for d in fake.domains], ["send.paper.example"])
        self.assertNotIn("paper.example", [d["name"] for d in fake.domains])

    def test_own_domain_publishes_only_the_dkim_record_under_send(self):
        fake = FakeStalwart()
        code, out, _ = self._run(["paper.example", "--own-domain"], fake)
        self.assertEqual(code, 0)
        self.assertIn("bl._domainkey.send.paper.example. 3600 IN TXT", out)
        for forbidden in (" MX ", "v=spf1", "_dmarc", "adkim=s", "IN TXT \"v=spf1"):
            self.assertNotIn(forbidden, out)
        records = psd.dns_records("send.paper.example", "bl", _key("k", "a", "bl"), "mx1.example", dkim_only=True)
        self.assertEqual([r["type"] for r in records], ["TXT"])

    def test_own_domain_refuses_when_the_apex_is_already_a_domain_on_mx1(self):
        fake = FakeStalwart(domains=[_domain("a", "paper.example")])
        code, out, err = self._run(["paper.example", "--own-domain"], fake)
        self.assertEqual(code, 2)
        self.assertIn("must not be one", err)
        self.assertEqual(fake.writes(), [], "a refused own-domain run writes nothing")
        self.assertEqual(out, "")

    def test_own_domain_refusal_is_raised_before_any_key_is_generated(self):
        fake = FakeStalwart(domains=[_domain("a", "paper.example")])
        with _against(fake) as gen, self.assertRaisesRegex(Refused, "must not be one"):
            psd.reconcile_with_key("send.paper.example", "bl", True, own_domain=True)
        gen.assert_not_called()

    def test_a_send_domain_can_exist_without_the_apex(self):
        fake = FakeStalwart(domains=[_domain("a", "send.paper.example")], keys=[_key("k", "a", "bl")])
        with _against(fake):
            plan, records = psd.reconcile("send.paper.example", "bl", dkim_only=True)
        self.assertTrue(plan.is_noop)
        self.assertEqual(fake.writes(), [])
        self.assertEqual([r["name"] for r in records], ["bl._domainkey.send.paper.example"])

    def test_a_plus_in_the_customers_domain_is_refused_before_any_call(self):
        fake = FakeStalwart()
        code, _, err = self._run(["paper+tag.example", "--own-domain"], fake)
        self.assertEqual(code, 2)
        self.assertEqual(fake.calls, [])

    def test_a_relay_is_never_configured_by_this_script(self):
        # mx1 must not route or relay for a customer domain: the only write the script makes is a
        # domain and a key; no routing, relay, or mailbox call exists in its JMAP vocabulary.
        fake = FakeStalwart()
        self._run(["paper.example", "--own-domain"], fake)
        methods = {c[0] for c in fake.calls}
        self.assertEqual(methods, {"x:Domain/get", "x:DkimSignature/get", "x:Domain/set", "x:DkimSignature/set"})


class RecordTests(unittest.TestCase):
    def test_full_record_set(self):
        records = dns_records("demo.example", "bl", _key("k", "a", "bl"), "mx1.example", dkim_only=False)
        self.assertEqual(
            records,
            [
                {"name": "bl._domainkey.demo.example", "type": "TXT", "value": "v=DKIM1; k=rsa; h=sha256; p=PUBKEY"},
                {"name": "demo.example", "type": "MX", "value": "10 mx1.example."},
                {"name": "demo.example", "type": "TXT", "value": "v=spf1 mx -all"},
                {"name": "_dmarc.demo.example", "type": "TXT", "value": DMARC_VALUE},
            ],
        )

    def test_dmarc_requests_aggregate_reports(self):
        self.assertIn("rua=mailto:rob@branchleft.co.uk", DMARC_VALUE)
        self.assertTrue(DMARC_VALUE.startswith("v=DMARC1; p=none; "))

    def test_dkim_only(self):
        records = dns_records("t.example", "bl", _key("k", "a", "bl"), "mx1.example", dkim_only=True)
        self.assertEqual([r["name"] for r in records], ["bl._domainkey.t.example"])

    def test_ed25519_key_is_tagged_as_such(self):
        key = _key("k", "a", "bl", key_type="Dkim1Ed25519Sha256")
        self.assertIn("k=ed25519;", dns_records("t.example", "bl", key, "mx1.example", True)[0]["value"])

    def test_unknown_key_type_and_missing_public_key_are_refused(self):
        with self.assertRaisesRegex(Refused, "unrecognised"):
            dns_records("t.example", "bl", _key("k", "a", "bl", key_type="Arc"), "mx1.example", True)
        with self.assertRaisesRegex(Refused, "no public key"):
            dns_records("t.example", "bl", _key("k", "a", "bl", public_key=""), "mx1.example", True)

    def test_zone_output_splits_long_txt_at_255(self):
        value = "v=DKIM1; k=rsa; h=sha256; p=" + "A" * 392
        text = format_zone([{"name": "bl._domainkey.d.example", "type": "TXT", "value": value},
                            {"name": "d.example", "type": "MX", "value": "10 mx1.example."}])
        first, second = text.splitlines()
        strings = first.split(" IN TXT ", 1)[1].split('" "')
        self.assertEqual(len(strings), 2)
        self.assertEqual(len(strings[0].strip('"')), 255)
        self.assertEqual("".join(s.strip('"') for s in strings), value)
        self.assertEqual(second, "d.example. 3600 IN MX 10 mx1.example.")


class FindKeyTests(unittest.TestCase):
    def test_returns_the_active_key(self):
        key = _key("k", "a", "bl")
        self.assertIs(find_key("d.example", "bl", [_domain("a", "d.example")], [key]), key)

    def test_missing_domain_missing_key_and_inactive_key_all_fail(self):
        with self.assertRaisesRegex(RuntimeError, "does not exist"):
            find_key("d.example", "bl", [], [])
        with self.assertRaisesRegex(RuntimeError, "no 'bl' key"):
            find_key("d.example", "bl", [_domain("a", "d.example")], [_key("k", "a", "other")])
        with self.assertRaisesRegex(RuntimeError, "not active"):
            find_key("d.example", "bl", [_domain("a", "d.example")], [_key("k", "a", "bl", "retired")])


class ValidationTests(unittest.TestCase):
    def test_accepts_ordinary_names(self):
        for name in ("demo.example.com", "a-b.example.co.uk", "x1.io"):
            self.assertEqual(validate_domain(name), name)
        for selector in ("bl", "bl2", "s1.keys"):
            self.assertEqual(validate_selector(selector), selector)

    def test_rejects_bad_names(self):
        for name in ("Demo.example.com", "example", "-a.example.com", "a..example.com",
                     "a.example.com.", "a example.com", "a.example.c0m", "a" * 250 + ".com"):
            with self.subTest(name=name), self.assertRaises(Refused):
                validate_domain(name)
        for selector in ("", "-bl", "bl_", "b l", "bl."):
            with self.subTest(selector=selector), self.assertRaises(Refused):
                validate_selector(selector)


class KeyGenerationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_real_openssl_produces_a_2048_bit_pkcs8_rsa_key(self):
        pem = psd.generate_private_key()
        self.assertTrue(pem.startswith("-----BEGIN " + "PRIVATE KEY-----"))
        out = subprocess.run(["openssl", "pkey", "-noout", "-text"], input=pem,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("2048 bit", out)

    def test_non_pkcs8_output_is_rejected(self):
        done = subprocess.CompletedProcess([], 0, stdout="garbage", stderr="")
        with mock.patch.object(psd.subprocess, "run", return_value=done):
            with self.assertRaisesRegex(RuntimeError, "no PKCS#8"):
                psd.generate_private_key()


class CredentialsTests(unittest.TestCase):
    def test_splits_username_from_secret_on_the_first_colon_only(self):
        # The secret itself may contain ':' -- split(":", 1) must not
        # truncate it.
        fd, path = tempfile.mkstemp()
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("admin:pass:word\n")
            with mock.patch.object(psd, "CREDENTIALS_PATH", path):
                self.assertEqual(psd._load_credentials(), ("admin", "pass:word"))
        finally:
            os.remove(path)


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class JmapTests(unittest.TestCase):
    def _respond(self, responses):
        body = json.dumps({"methodResponses": responses}).encode()
        return mock.patch.object(psd.urllib.request, "urlopen", return_value=_Response(body))

    def test_returns_responses_and_sends_basic_auth(self):
        with self._respond([["x:Domain/get", {"list": []}, "0"]]) as urlopen:
            out = psd._jmap(("u", "p"), [["x:Domain/get", {}, "0"]])
        self.assertEqual(out[0][1], {"list": []})
        request = urlopen.call_args[0][0]
        self.assertEqual(request.get_header("Authorization"), "Basic dTpw")
        self.assertEqual(json.loads(request.data)["methodCalls"], [["x:Domain/get", {}, "0"]])

    def test_method_error_raises(self):
        with self._respond([["error", {"type": "forbidden"}, "0"]]), self.assertRaisesRegex(RuntimeError, "forbidden"):
            psd._jmap(("u", "p"), [])

    def test_rejected_object_raises_even_when_the_call_succeeds(self):
        for key in ("notCreated", "notUpdated", "notDestroyed"):
            with self.subTest(key=key), self._respond([["x:Domain/set", {key: {"d": {"type": "x"}}}, "0"]]):
                with self.assertRaisesRegex(RuntimeError, key):
                    psd._jmap(("u", "p"), [])


class MainTests(unittest.TestCase):
    def _run(self, argv, fake):
        out, err = io.StringIO(), io.StringIO()
        with _against(fake), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = psd.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_create_then_noop_output_and_the_private_key_is_never_printed(self):
        fake = FakeStalwart()
        code, out, err = self._run(["demo.example"], fake)
        self.assertEqual(code, 0)
        self.assertIn("created the domain and its DKIM key", out)
        self.assertIn("bl._domainkey.demo.example. 3600 IN TXT", out)
        code, out2, _ = self._run(["demo.example"], fake)
        self.assertEqual(code, 0)
        self.assertIn("already present, no-op", out2)
        for text in (out, err, out2):
            self.assertNotIn("NOT-A-REAL-KEY-MARKER", text)
            self.assertNotIn("PRIVATE KEY", text)

    def test_resume_output_names_only_the_key(self):
        code, out, _ = self._run(["demo.example"], FakeStalwart(domains=[_domain("a", "demo.example")]))
        self.assertEqual(code, 0)
        self.assertIn("created its DKIM key", out)

    def test_json_output(self):
        code, out, _ = self._run(["demo.example", "--selector", "s2", "--dkim-only", "--json"], FakeStalwart())
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual((parsed["domain"], parsed["selector"], parsed["changed"]), ("demo.example", "s2", True))
        self.assertEqual([r["name"] for r in parsed["records"]], ["s2._domainkey.demo.example"])

    def test_refusal_exits_2(self):
        fake = FakeStalwart(domains=[_domain("a", "main.example", "Automatic")], keys=[_key("k", "a", "v1")])
        code, out, err = self._run(["main.example"], fake)
        self.assertEqual(code, 2)
        self.assertIn("provision_sending_domain: refused: ", err)
        self.assertNotIn("nothing written", err)
        self.assertEqual(out, "")

    def test_invalid_name_exits_2_before_any_call(self):
        fake = FakeStalwart()
        code, _, err = self._run(["Demo.Example"], fake)
        self.assertEqual(code, 2)
        self.assertEqual(fake.calls, [])

    def test_unreachable_api_exits_1(self):
        def unreachable(auth, calls):
            raise urllib.error.URLError("refused")

        code, _, err = self._run(["demo.example"], unreachable)
        self.assertEqual(code, 1)
        self.assertIn("could not reach", err)


class ReadOnlyTests(unittest.TestCase):
    def test_absent_domain_is_planned_and_nothing_is_written_or_generated(self):
        fake = FakeStalwart()
        with _against(fake) as gen:
            plan, records = psd.reconcile("demo.example", "bl", dkim_only=False, read_only=True)
        self.assertFalse(plan.is_noop)
        self.assertEqual(records, [])
        self.assertEqual(fake.writes(), [])
        self.assertEqual((fake.domains, fake.keys), ([], []))
        gen.assert_not_called()

    def test_domain_without_its_key_is_planned_and_nothing_is_written_or_generated(self):
        fake = FakeStalwart(domains=[_domain("a", "demo.example")])
        with _against(fake) as gen:
            plan, records = psd.reconcile("demo.example", "bl", dkim_only=True, read_only=True)
        self.assertTrue(plan.create_key and not plan.create_domain)
        self.assertEqual(records, [])
        self.assertEqual(fake.writes(), [])
        gen.assert_not_called()

    def test_present_key_gives_its_record_and_writes_nothing(self):
        fake = FakeStalwart(domains=[_domain("a", "demo.example")], keys=[_key("k", "a", "bl")])
        with _against(fake) as gen:
            plan, records = psd.reconcile("demo.example", "bl", dkim_only=True, read_only=True)
        self.assertTrue(plan.is_noop)
        self.assertEqual([r["name"] for r in records], ["bl._domainkey.demo.example"])
        self.assertEqual(fake.writes(), [])
        gen.assert_not_called()

    def test_a_refusal_is_still_a_refusal(self):
        fake = FakeStalwart(domains=[_domain("a", "main.example", "Automatic")])
        with _against(fake) as gen, self.assertRaises(Refused):
            psd.reconcile("main.example", "bl", dkim_only=False, read_only=True)
        self.assertEqual(fake.writes(), [])
        gen.assert_not_called()


class ReadOnlyMainTests(unittest.TestCase):
    def _run(self, argv, fake):
        out, err = io.StringIO(), io.StringIO()
        with _against(fake), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = psd.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_read_only_json_for_a_missing_key_is_changed_with_no_records(self):
        fake = FakeStalwart()
        code, out, _ = self._run(["demo.example", "--read-only", "--json"], fake)
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertEqual((parsed["changed"], parsed["records"]), (True, []))
        self.assertEqual(fake.writes(), [])

    def test_read_only_text_says_would_create(self):
        code, out, _ = self._run(["demo.example", "--read-only"], FakeStalwart())
        self.assertEqual(code, 0)
        self.assertIn("would create the domain and its DKIM key", out)
        self.assertNotIn("3600 IN", out, "a read-only run publishes no record it has not made")

    def test_read_only_refusal_exits_2(self):
        fake = FakeStalwart(domains=[_domain("a", "main.example", "Automatic")])
        code, out, err = self._run(["main.example", "--read-only"], fake)
        self.assertEqual(code, 2)
        self.assertIn("provision_sending_domain: refused: ", err)
        self.assertNotIn("nothing written", err)
        self.assertEqual(out, "")

    def test_read_only_unreachable_api_exits_1(self):
        def unreachable(auth, calls):
            raise urllib.error.URLError("refused")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(psd, "_jmap", unreachable), mock.patch.object(
            psd, "_load_credentials", return_value=("admin", "x")
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = psd.main(["demo.example", "--read-only"])
        self.assertEqual(code, 1)
        self.assertIn("could not reach", err.getvalue())


SSH_LINE_RE = re.compile(r"^ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ[A-Za-z0-9+/]{342}$")


def _key_files(directory: str, bits: int = 2048) -> str:
    path = os.path.join(directory, f"key{bits}.pem")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", path],
        check=True, capture_output=True,
    )
    os.chmod(path, 0o600)
    return path


def _spki_b64(path: str) -> str:
    der = subprocess.run(["openssl", "rsa", "-in", path, "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return base64.b64encode(der).decode("ascii")


def _private_integers(path: str) -> list[bytes]:
    """The private-only integers of a key (exponent and both primes), read from openssl's text."""
    text = subprocess.run(["openssl", "pkey", "-in", path, "-noout", "-text"],
                          check=True, capture_output=True, text=True).stdout
    found: list[list[int]] = []
    current: list[int] | None = None
    for line in text.splitlines():
        if line.startswith(("privateExponent:", "prime1:", "prime2:")):
            current = []
            found.append(current)
        elif current is not None and line.startswith(" ") and ":" in line:
            current.extend(int(b, 16) for b in line.strip().split(":") if b)
        else:
            current = None
    return [bytes(v).lstrip(b"\x00") for v in found]


def _leak_needles(path: str) -> tuple[list[bytes], list[str]]:
    """Binary windows of the private integers, and text lines of the PEM body from its private part.

    The windows must not appear in any base64 that is printed; the lines must not appear as text.
    """
    windows: list[bytes] = []
    for number in _private_integers(path):
        windows += [number[0:16], number[len(number) // 2 : len(number) // 2 + 16]]
    with open(path, encoding="ascii") as f:
        body = [line for line in f.read().splitlines() if line and not line.startswith("-----")]
    return windows, [line[:40] for line in body[10:] if len(line) >= 40]


def _decoded_runs(text: str) -> list[bytes]:
    """Every base64-looking run of the text, decoded at each of its four alignments."""
    decoded: list[bytes] = []
    for run in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        for offset in range(4):
            body = run[offset:]
            body = body[: len(body) // 4 * 4]
            try:
                decoded.append(base64.b64decode(body))
            except ValueError:
                pass
    return decoded


class SshPublicKeyTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("openssl"), "ssh-keygen or openssl missing")
    def test_twenty_keys_give_the_line_ssh_keygen_and_openssl_give(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i in range(20):
                path = os.path.join(tmp, f"k{i}.pem")
                subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                                "rsa_keygen_bits:2048", "-out", path], check=True, capture_output=True)
                os.chmod(path, 0o600)
                expected = subprocess.run(["ssh-keygen", "-y", "-f", path],
                                          check=True, capture_output=True, text=True).stdout.strip()
                self.assertEqual(psd.ssh_public_key(_spki_b64(path)), expected)
                self.assertRegex(expected, SSH_LINE_RE)
                self.assertEqual(len(expected.split(" ")), 2, "no comment after the key")

    def test_the_line_has_the_pattern_the_role_checks_for_and_no_padding(self):
        der = psd.RSA_SPKI_HEAD + bytes([0x80]) + bytes(255) + psd.RSA_SPKI_TAIL
        line = psd.ssh_public_key(base64.b64encode(der).decode("ascii"))
        self.assertRegex(line, SSH_LINE_RE)
        self.assertEqual(len(line), len("ssh-rsa ") + 372)
        self.assertFalse(line.endswith("="))

    def test_a_pkcs8_private_key_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(_key_files(tmp), encoding="ascii") as f:
                pem = f.read()
        der = base64.b64decode("".join(pem.split("\n")[1:-2]))
        with self.assertRaises(Refused):
            psd.ssh_public_key(base64.b64encode(der).decode("ascii"))

    @unittest.skipUnless(shutil.which("openssl"), "openssl missing")
    def test_other_sizes_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            for bits in (1024, 3072, 4096):
                with self.subTest(bits=bits):
                    with self.assertRaises(Refused):
                        psd.ssh_public_key(_spki_b64(_key_files(tmp, bits)))

    def test_every_fixed_byte_and_the_top_bit_is_checked(self):
        good = bytearray(psd.RSA_SPKI_HEAD + bytes([0x80]) + bytes(255) + psd.RSA_SPKI_TAIL)
        psd.ssh_public_key(base64.b64encode(bytes(good)).decode("ascii"))
        positions = list(range(33)) + list(range(289, 294)) + [33]
        for pos in positions:
            with self.subTest(pos=pos):
                bad = bytearray(good)
                bad[pos] ^= 0x01 if pos != 33 else 0x80
                with self.assertRaises(Refused):
                    psd.ssh_public_key(base64.b64encode(bytes(bad)).decode("ascii"))
        with self.assertRaises(Refused):
            psd.ssh_public_key(base64.b64encode(bytes(good[:-1])).decode("ascii"))
        with self.assertRaises(Refused):
            psd.ssh_public_key(base64.b64encode(bytes(good) + b"\x00").decode("ascii"))

    def test_text_that_is_not_base64_is_refused(self):
        for text in ("", "!!!!", "not base64 at all"):
            with self.subTest(text=text), self.assertRaises(Refused):
                psd.ssh_public_key(text)


class PublicHalfOnlyTests(unittest.TestCase):
    """Only the public half may come out of a run: no private integer, no PEM line, in any output."""

    def _run(self, argv, fake, pem):
        out, err = io.StringIO(), io.StringIO()
        with _against(fake, pem=pem), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = psd.main(argv)
        return code, out.getvalue(), err.getvalue()

    @unittest.skipUnless(shutil.which("openssl"), "openssl missing")
    def test_no_private_material_in_json_or_text_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _key_files(tmp)
            with open(path, encoding="ascii") as f:
                pem = f.read()
            windows, lines = _leak_needles(path)
            self.assertEqual(len(windows), 6, "the private integers were not read")
            for argv in (["sites.example", "--dkim-only", "--json"], ["sites.example", "--dkim-only"]):
                with self.subTest(argv=argv):
                    code, out, err = self._run(argv, FakeStalwart(), pem)
                    self.assertEqual(code, 0)
                    self.assertNotIn("PRIVATE KEY", out + err)
                    for line in lines:
                        self.assertNotIn(line, out + err)
                    for blob in _decoded_runs(out + err):
                        self.assertNotIn(b"PRIVATE KEY", blob, "a base64 run decodes to a PEM")
                        for window in windows:
                            self.assertNotIn(window, blob)

    def test_the_answer_carries_the_key_only_when_there_is_one(self):
        fake = FakeStalwart()
        code, out, _ = self._run(["sites.example", "--json"], fake, FAKE_PEM)
        parsed = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(psd.ssh_public_key(fake.keys[0]["publicKey"]), parsed["ssh_public_key"])
        code, out, _ = self._run(
            ["sites.example", "--json", "--read-only"],
            FakeStalwart(domains=[_domain("a", "sites.example", "Manual")]),
            FAKE_PEM,
        )
        self.assertEqual(code, 0)
        self.assertNotIn("ssh_public_key", json.loads(out))

    def test_a_key_that_is_not_rsa_2048_refuses_the_run_and_prints_nothing(self):
        bad = _key("k1", "d1", "bl", public_key="MIIEvQIBADANBgkqhkiG9w0BAQEFAASC")
        fake = FakeStalwart(domains=[_domain("d1", "sites.example", "Manual")], keys=[bad])
        code, out, err = self._run(["sites.example", "--json"], fake, FAKE_PEM)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("refused", err)



if __name__ == "__main__":
    unittest.main()
