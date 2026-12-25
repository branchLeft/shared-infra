#!/usr/bin/env python3
"""Unit tests for provision_collector_submission_credential.py.
Run with: python3 -m unittest discover -s mail/provision -p 'test_*.py' -v
"""
import contextlib
import copy
import io
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from unittest import mock

import provision_collector_submission_credential as pc

ADDRESS = "collector@trypublicpress.co.uk"
SECRET = "s3cr3t-value-that-must-never-be-printed"


class MainDomainNeverAllowedTests(unittest.TestCase):
    """The control the containment design rests on: the committed sending set
    must never include the main domain or anything under it."""

    def test_committed_sending_domains_pass_validation(self):
        pc.validate_sending_domains(pc.COLLECTOR_SENDING_DOMAINS)

    def test_committed_sending_domains_exclude_the_main_domain_and_its_subdomains(self):
        for domain in pc.COLLECTOR_SENDING_DOMAINS:
            self.assertNotEqual(domain, pc.MAIN_DOMAIN)
            self.assertFalse(domain.endswith("." + pc.MAIN_DOMAIN), domain)

    def test_rendered_expression_never_names_the_main_domain(self):
        expression = pc.build_is_sender_allowed(pc.collector_address(), pc.COLLECTOR_SENDING_DOMAINS)

        self.assertNotIn(pc.MAIN_DOMAIN, expression["match"]["0"]["then"])

    def test_main_domain_is_refused(self):
        with self.assertRaises(pc.Refused):
            pc.validate_sending_domains(("trypublicpress.co.uk", "branchleft.co.uk"))

    def test_subdomain_of_the_main_domain_is_refused(self):
        with self.assertRaises(pc.Refused):
            pc.validate_sending_domains(("demo.branchleft.co.uk",))

    def test_build_refuses_the_main_domain_too(self):
        with self.assertRaises(pc.Refused):
            pc.build_is_sender_allowed(ADDRESS, ("branchleft.co.uk",))

    def test_main_refuses_before_any_api_call_if_the_set_includes_the_main_domain(self):
        with mock.patch.object(pc, "COLLECTOR_SENDING_DOMAINS", ("branchleft.co.uk",)), \
                mock.patch.object(pc.configure_stalwart, "_load_credentials") as load, \
                mock.patch.object(pc.configure_stalwart, "_jmap_call") as call:
            with self.assertRaises(pc.Refused):
                pc.main([])
        load.assert_not_called()
        call.assert_not_called()


class VersionPinTests(unittest.TestCase):
    def test_the_pinned_stalwart_is_the_version_the_scope_was_proven_on(self):
        compose = pathlib.Path(__file__).resolve().parent / "docker-compose.yml"
        pins = re.findall(r"image:\s*stalwartlabs/stalwart:([^@\s]+)", compose.read_text(encoding="utf-8"))

        self.assertEqual(
            pins,
            [pc.VERIFIED_STALWART_VERSION],
            "the Stalwart pin changed: an expression that no longer compiles falls back "
            "silently to its default, which can open the collector's scope. After the "
            "upgrade, re-run check_collector_sender_scope.py once on the mail host, then "
            "update VERIFIED_STALWART_VERSION. See provision_collector_submission_credential.md.",
        )

    def test_the_pinned_stalwart_image_is_its_verified_tag_at_a_sha256_digest(self):
        compose = pathlib.Path(__file__).resolve().parent / "docker-compose.yml"
        refs = re.findall(r"image:\s*stalwartlabs/stalwart:(\S+)", compose.read_text(encoding="utf-8"))

        self.assertEqual(len(refs), 1, "exactly one Stalwart image reference must be pinned")
        tag, _, digest = refs[0].partition("@")
        self.assertEqual(
            tag,
            pc.VERIFIED_STALWART_VERSION,
            "the tag before '@' must be the verified version",
        )
        self.assertRegex(
            digest,
            r"^sha256:[0-9a-f]{64}$",
            "the Stalwart image must be pinned by sha256 digest after the tag, so a re-pushed tag cannot change what runs",
        )


class ValidateSendingDomainsTests(unittest.TestCase):
    def test_lookalike_that_merely_ends_with_the_main_name_is_allowed(self):
        pc.validate_sending_domains(("notbranchleft.co.uk",))

    def test_rejects_empty(self):
        with self.assertRaises(pc.Refused):
            pc.validate_sending_domains(())

    def test_rejects_upper_case(self):
        with self.assertRaises(pc.Refused):
            pc.validate_sending_domains(("TryPublicPress.co.uk",))

    def test_rejects_a_quote_that_would_break_out_of_the_expression(self):
        with self.assertRaises(pc.Refused):
            pc.validate_sending_domains(("x.co.uk' || true || '",))

    def test_rejects_duplicates(self):
        with self.assertRaises(pc.Refused):
            pc.validate_sending_domains(("a.co.uk", "a.co.uk"))

    def test_collector_address_rejects_a_quote(self):
        with self.assertRaises(pc.Refused):
            pc.collector_address("coll'ector", "trypublicpress.co.uk")


class ExpressionBuilderTests(unittest.TestCase):
    def test_is_sender_allowed_selects_only_the_collector(self):
        expression = pc.build_is_sender_allowed(ADDRESS, ("a.co.uk",))

        self.assertEqual(expression["match"]["0"]["if"], f"authenticated_as == '{ADDRESS}'")
        self.assertEqual(expression["match"]["0"]["then"], "sender_domain == 'a.co.uk'")

    def test_is_sender_allowed_keeps_stalwarts_default_for_everyone_else(self):
        expression = pc.build_is_sender_allowed(ADDRESS, ("a.co.uk",))

        self.assertEqual(
            expression["else"],
            "!is_empty(authenticated_as) || !key_exists('spam-block', sender_domain)",
        )

    def test_several_domains_are_ored(self):
        expression = pc.build_is_sender_allowed(ADDRESS, ("a.co.uk", "b.org"))

        self.assertEqual(
            expression["match"]["0"]["then"],
            "sender_domain == 'a.co.uk' || sender_domain == 'b.org'",
        )

    def test_must_match_sender_is_relaxed_for_the_collector_only(self):
        expression = pc.build_must_match_sender(ADDRESS)

        self.assertEqual(expression["match"]["0"], {"if": f"authenticated_as == '{ADDRESS}'", "then": "false"})
        self.assertEqual(expression["else"], "true")

    def test_both_expressions_select_the_same_sessions(self):
        self.assertEqual(
            pc.build_is_sender_allowed(ADDRESS, ("a.co.uk",))["match"]["0"]["if"],
            pc.build_must_match_sender(ADDRESS)["match"]["0"]["if"],
        )


class PlanExpressionTests(unittest.TestCase):
    target = pc.build_is_sender_allowed(ADDRESS, ("a.co.uk",))
    default = pc.DEFAULT_IS_SENDER_ALLOWED

    def plan(self, current):
        return pc.plan_expression(current, self.target, self.default, "field")

    def test_already_reconciled_is_a_no_op(self):
        self.assertIsNone(self.plan(copy.deepcopy(self.target)))

    def test_whitespace_differences_are_not_a_change(self):
        current = copy.deepcopy(self.target)
        current["else"] = "  " + current["else"].replace(" || ", "  ||  ")

        self.assertIsNone(self.plan(current))

    def test_unset_field_is_written(self):
        self.assertEqual(self.plan(None), self.target)

    def test_default_with_no_match_key_is_written(self):
        self.assertEqual(self.plan({"else": self.default}), self.target)

    def test_default_with_empty_match_is_written(self):
        self.assertEqual(self.plan({"match": {}, "else": self.default}), self.target)

    def test_own_earlier_output_with_another_domain_list_is_updated(self):
        earlier = pc.build_is_sender_allowed(ADDRESS, ("old.co.uk",))

        self.assertEqual(self.plan(earlier), self.target)

    def test_a_foreign_match_branch_is_refused(self):
        with self.assertRaises(pc.Refused):
            self.plan({"match": {"0": {"if": "authenticated_as == 'x@y.z'", "then": "true"}}, "else": self.default})

    def test_an_extra_branch_beside_ours_is_refused(self):
        current = copy.deepcopy(self.target)
        current["match"]["1"] = {"if": "true", "then": "true"}

        with self.assertRaises(pc.Refused):
            self.plan(current)

    def test_a_changed_default_is_refused(self):
        with self.assertRaises(pc.Refused):
            self.plan({"match": {}, "else": "true"})

    def test_an_unexpected_shape_is_refused(self):
        with self.assertRaises(pc.Refused):
            self.plan("true")

    def test_a_list_shaped_match_is_read_the_same_as_a_keyed_one(self):
        current = copy.deepcopy(self.target)
        current["match"] = [current["match"]["0"]]

        self.assertIsNone(self.plan(current))


class RecordedSecretTests(unittest.TestCase):
    def test_a_malformed_line_fails_with_a_reason_not_a_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "creds")
            with open(path, "w", encoding="utf-8") as f:
                f.write("no-separator-here\n")
            with mock.patch.object(pc, "SERVICE_CREDENTIALS_PATH", path):
                with self.assertRaisesRegex(RuntimeError, "malformed"):
                    pc._load_recorded_secret()

    def test_another_label_is_not_returned(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "creds")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\nblog-ghost-smtp:other\ncollector-smtp:mine\n")
            with mock.patch.object(pc, "SERVICE_CREDENTIALS_PATH", path):
                self.assertEqual(pc._load_recorded_secret(), "mine")


class MailStageHookTests(unittest.TestCase):
    def test_defaults_pass(self):
        pc.check_mail_stage_hooks({"rewrite": {"else": "false"}, "script": {"match": {}, "else": "false"}})

    def test_absent_fields_pass(self):
        pc.check_mail_stage_hooks({})

    def test_a_rewrite_is_refused(self):
        with self.assertRaises(pc.Refused):
            pc.check_mail_stage_hooks({"rewrite": {"else": "'x@y.z'"}})

    def test_a_conditional_script_is_refused(self):
        with self.assertRaises(pc.Refused):
            pc.check_mail_stage_hooks({"script": {"match": {"0": {"if": "true", "then": "'s'"}}, "else": "false"}})


class CreateArgsTests(unittest.TestCase):
    def test_app_password_replaces_permissions_with_exactly_submission(self):
        args = pc.build_app_password_create_args("d", pc.CREDENTIAL_PERMISSIONS)

        self.assertEqual(args["permissions"]["@type"], "Replace")
        self.assertEqual(args["permissions"]["permissions"], {"authenticate": True, "emailSend": True})

    def test_an_empty_replace_list_is_refused(self):
        with self.assertRaises(pc.Refused):
            pc.build_app_password_create_args("d", ())

    def test_account_has_no_password_of_its_own(self):
        args = pc.build_account_create_args("collector", "d1")

        self.assertNotIn("credentials", args)
        self.assertEqual(args["@type"], "User")


class PlanCredentialTests(unittest.TestCase):
    def test_fresh(self):
        self.assertEqual(pc.plan_credential(False, False, False), "create")

    def test_reconciled(self):
        self.assertEqual(pc.plan_credential(True, True, True), "none")

    def test_orphaned(self):
        self.assertEqual(pc.plan_credential(True, True, False), "orphaned")

    def test_a_stale_local_record_is_refused(self):
        with self.assertRaises(pc.Refused):
            pc.plan_credential(True, False, True)


class PlatformDomainTests(unittest.TestCase):
    def test_the_platform_domain_is_refused_as_a_sending_domain(self):
        with self.assertRaises(pc.Refused):
            pc.validate_sending_domains(("publicpress.co.uk",))

    def test_a_name_under_the_platform_domain_is_refused_as_a_sending_domain(self):
        with self.assertRaises(pc.Refused):
            pc.validate_sending_domains(("sites.publicpress.co.uk",))

    def test_a_lookalike_under_the_platform_name_is_allowed_as_a_sending_domain(self):
        pc.validate_sending_domains(("notpublicpress.co.uk",))

    def test_the_parent_is_accepted_exactly(self):
        self.assertEqual(pc.validate_parent_domain("sites.publicpress.co.uk"), "sites.publicpress.co.uk")

    def test_the_parent_refuses_everything_else(self):
        for name in (
            "publicpress.co.uk",
            "a.sites.publicpress.co.uk",
            "sites.publicpress.co.uk.evil.test",
            "sites.publicpress.co.uk.invalid",
            "trypublicpress.co.uk",
        ):
            with self.subTest(name=name), self.assertRaises(pc.Refused):
                pc.validate_parent_domain(name)

    def test_sender_rule_with_the_parent_has_the_three_terms(self):
        expression = pc.build_is_sender_allowed(
            ADDRESS, pc.COLLECTOR_SENDING_DOMAINS, (pc.COLLECTOR_PARENT_DOMAIN,)
        )

        self.assertEqual(
            expression["match"]["0"]["then"],
            "sender_domain == 'trypublicpress.co.uk' || sender_domain == 'sites.publicpress.co.uk' "
            "|| ends_with(sender_domain, '.sites.publicpress.co.uk')",
        )

    def test_signing_rule_is_the_collector_under_the_parent_signed_as_the_parent(self):
        expression = pc.build_dkim_sign_domain(ADDRESS)

        self.assertEqual(
            expression["match"]["0"],
            {
                "if": f"authenticated_as == '{ADDRESS}' && (sender_domain == 'sites.publicpress.co.uk' "
                "|| ends_with(sender_domain, '.sites.publicpress.co.uk'))",
                "then": "'sites.publicpress.co.uk'",
            },
        )
        self.assertEqual(expression["match"]["1"], pc.SHIPPED_SIGN_BRANCH)
        self.assertEqual(expression["else"], "false")


class SigningRulePlanTests(unittest.TestCase):
    target = pc.build_dkim_sign_domain(ADDRESS)

    def plan(self, current):
        return pc.plan_dkim_sign_domain(current, self.target)

    def test_our_expression_is_a_no_op(self):
        self.assertIsNone(self.plan(copy.deepcopy(self.target)))

    def test_shipped_expression_is_written(self):
        self.assertEqual(self.plan(copy.deepcopy(pc.DEFAULT_DKIM_SIGN_DOMAIN)), self.target)

    def test_whitespace_differences_in_ours_are_not_a_change(self):
        current = copy.deepcopy(self.target)
        current["match"]["0"]["if"] = "  " + current["match"]["0"]["if"].replace(" && ", "  &&  ")

        self.assertIsNone(self.plan(current))

    def test_each_unrecognised_signing_rule_is_refused(self):
        extra = copy.deepcopy(self.target)
        extra["match"]["2"] = {"if": "true", "then": "sender_domain"}
        changed_else = copy.deepcopy(self.target)
        changed_else["else"] = "true"
        changed_then = copy.deepcopy(self.target)
        changed_then["match"]["0"]["then"] = "sender_domain"
        cases = {
            "extra branch": extra,
            "changed else": changed_else,
            "changed then": changed_then,
            "absent": None,
            "wrong shape": "true",
            "empty match": {"match": {}, "else": "false"},
        }
        for name, current in cases.items():
            with self.subTest(name=name), self.assertRaises(pc.Refused):
                self.plan(current)


class SenderThenTests(unittest.TestCase):
    target = pc.build_is_sender_allowed(ADDRESS, ("a.co.uk",), (pc.COLLECTOR_PARENT_DOMAIN,))

    def test_an_unrecognised_sender_then_is_refused(self):
        current = copy.deepcopy(self.target)
        current["match"]["0"]["then"] = "sender_domain == 'a.co.uk' || true"
        with self.assertRaises(pc.Refused):
            pc.plan_expression(current, self.target, pc.DEFAULT_IS_SENDER_ALLOWED, "field")

    def test_a_then_of_another_form_is_refused(self):
        current = copy.deepcopy(self.target)
        current["match"]["0"]["then"] = "key_exists('spam-block', sender_domain)"
        with self.assertRaises(pc.Refused):
            pc.plan_expression(current, self.target, pc.DEFAULT_IS_SENDER_ALLOWED, "field")

    def test_an_earlier_list_of_our_own_forms_is_still_replaced(self):
        earlier = pc.build_is_sender_allowed(ADDRESS, ("old.co.uk",))

        self.assertEqual(pc.plan_expression(earlier, self.target, pc.DEFAULT_IS_SENDER_ALLOWED, "field"), self.target)


class FakeStalwart:
    """In-memory stand-in for the x:* methods main() calls, recording writes."""

    def __init__(
        self,
        domains=("branchleft.co.uk", "trypublicpress.co.uk", "sites.publicpress.co.uk"),
    ):
        self.domains = [{"id": f"d{i}", "name": name} for i, name in enumerate(domains)]
        self.accounts = []
        self.app_passwords = {}
        # One active key, selector bl, on the parent (d2 in the default domain list).
        self.signatures = [{"id": "k1", "domainId": "d2", "selector": "bl", "stage": "active"}]
        self.singletons = {
            "SenderAuth": {"id": "singleton", "dkimSignDomain": copy.deepcopy(pc.DEFAULT_DKIM_SIGN_DOMAIN)},
            "MtaStageMail": {"id": "singleton", "isSenderAllowed": {"match": {}, "else": pc.DEFAULT_IS_SENDER_ALLOWED},
                             "rewrite": {"match": {}, "else": "false"}, "script": {"match": {}, "else": "false"}},
            "MtaStageAuth": {"id": "singleton", "mustMatchSender": {"match": {}, "else": "true"}},
        }
        self.writes = []
        self.drop_writes_to = None
        self.reject_writes_to = None

    def __call__(self, auth, method, args):
        object_type, verb = method[2:].split("/")
        if verb == "get":
            if object_type == "Domain":
                return {"list": copy.deepcopy(self.domains)}
            if object_type == "Account":
                return {"list": copy.deepcopy(self.accounts)}
            if object_type == "DkimSignature":
                return {"list": copy.deepcopy(self.signatures)}
            if object_type == "AppPassword":
                return {"list": copy.deepcopy(self.app_passwords.get(args["accountId"], []))}
            return {"list": [copy.deepcopy(self.singletons[object_type])]}
        self.writes.append(object_type)
        if object_type == "Account":
            created = args["create"]["c"]
            self.accounts.append({"id": "a1", "name": created["name"], "domainId": created["domainId"]})
            return {"created": {"c": {"id": "a1"}}}
        if object_type == "AppPassword" and "destroy" in args:
            entries = self.app_passwords.get(args["accountId"], [])
            self.app_passwords[args["accountId"]] = [e for e in entries if e["id"] not in args["destroy"]]
            return {"destroyed": list(args["destroy"])}
        if object_type == "AppPassword":
            entries = self.app_passwords.setdefault(args["accountId"], [])
            entries.append({"id": f"p{len(entries)}", "description": args["create"]["s"]["description"]})
            return {"created": {"s": {"secret": SECRET}}}
        if object_type == self.reject_writes_to:
            return {"notUpdated": {"singleton": {"type": "invalidProperties"}}}
        if object_type != self.drop_writes_to:
            self.singletons[object_type].update(copy.deepcopy(args["update"]["singleton"]))
        return {"updated": {"singleton": None}}


class MainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.creds = os.path.join(self.tmp.name, "service-credentials")
        self.marker = os.path.join(self.tmp.name, "restart-owed")
        self.fake = FakeStalwart()
        self.restart = mock.MagicMock()
        for patcher in (
            mock.patch.object(pc, "SERVICE_CREDENTIALS_PATH", self.creds),
            mock.patch.object(pc, "RESTART_OWED_PATH", self.marker),
            mock.patch.object(pc.configure_stalwart, "_jmap_call", self.fake),
            mock.patch.object(pc.configure_stalwart, "_load_credentials", return_value=("admin", "x")),
            mock.patch.object(pc.configure_stalwart, "_wait_for_stalwart_ready"),
            mock.patch.object(pc.subprocess, "run", self.restart),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pc.main(list(argv))
        return code, out.getvalue() + err.getvalue()

    def test_dry_run_reads_and_plans_but_writes_nothing(self):
        code, output = self.run_main("--dry-run")

        self.assertEqual(code, 0)
        self.assertEqual(self.fake.writes, [])
        self.restart.assert_not_called()
        self.assertFalse(os.path.exists(self.creds))
        self.assertIn(
            "would set SenderAuth.dkimSignDomain; set MtaStageMail.isSenderAllowed; "
            "set MtaStageAuth.mustMatchSender; "
            "create the account collector@trypublicpress.co.uk; create the app password",
            output,
        )

    def test_dry_run_still_refuses(self):
        self.fake.singletons["MtaStageAuth"]["mustMatchSender"] = {"match": {}, "else": "false"}

        with self.assertRaises(pc.Refused):
            self.run_main("--dry-run")

    def test_dry_run_after_a_real_run_would_change_nothing(self):
        self.run_main()

        _, output = self.run_main("--dry-run")

        self.assertIn("would change nothing", output)

    def test_fresh_server_writes_the_domain_check_before_relaxing_the_exact_match(self):
        code, _ = self.run_main()

        self.assertEqual(code, 0)
        self.assertEqual(
            self.fake.writes, ["SenderAuth", "MtaStageMail", "MtaStageAuth", "Account", "AppPassword"]
        )

    def test_fresh_server_records_the_secret_under_the_label_and_never_prints_it(self):
        _, output = self.run_main()

        with open(self.creds, encoding="utf-8") as f:
            self.assertEqual(f.read(), f"collector-smtp:{SECRET}\n")
        self.assertEqual(os.stat(self.creds).st_mode & 0o777, 0o600)
        self.assertNotIn(SECRET, output)

    def test_fresh_server_restarts_stalwart(self):
        self.run_main()

        self.restart.assert_called_once_with(["docker", "restart", "stalwart"], check=True, capture_output=True)

    def test_second_run_is_read_only_and_does_not_restart(self):
        self.run_main()
        self.fake.writes.clear()
        self.restart.reset_mock()

        code, output = self.run_main()

        self.assertEqual(code, 0)
        self.assertEqual(self.fake.writes, [])
        self.restart.assert_not_called()
        self.assertIn("already provisioned", output)

    def test_a_hand_edited_expression_stops_everything_before_any_write(self):
        self.fake.singletons["MtaStageAuth"]["mustMatchSender"] = {"match": {}, "else": "false"}

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])

    def test_a_set_rewrite_stops_everything_before_any_write(self):
        self.fake.singletons["MtaStageMail"]["rewrite"] = {"match": {}, "else": "'x@y.z'"}

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])

    def test_a_missing_sending_domain_stops_everything_before_any_write(self):
        self.fake.domains = [{"id": "d0", "name": "branchleft.co.uk"}]

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])

    def test_an_orphaned_credential_exits_non_zero_without_writing(self):
        self.fake.accounts.append({"id": "a1", "name": "collector", "domainId": "d1"})
        self.fake.app_passwords["a1"] = [{"id": "p0", "description": pc.APP_PASSWORD_DESCRIPTION}]

        code, _ = self.run_main()

        self.assertEqual(code, 1)
        self.assertEqual(self.fake.writes, [])

    def test_restart_happens_before_the_account_is_created(self):
        order = []
        self.restart.side_effect = lambda *a, **k: order.append("restart")
        real = self.fake.__call__

        def tracking(auth, method, args):
            if method.endswith("/set"):
                order.append(method[2:].split("/")[0])
            return real(auth, method, args)

        with mock.patch.object(pc.configure_stalwart, "_jmap_call", tracking):
            self.run_main()

        self.assertEqual(
            order, ["SenderAuth", "MtaStageMail", "MtaStageAuth", "restart", "Account", "AppPassword"]
        )

    def test_revoke_destroys_only_the_collector_credential_and_its_record(self):
        self.run_main()
        self.fake.app_passwords["a1"].append({"id": "other", "description": "something-else"})
        with open(self.creds, "a", encoding="utf-8") as f:
            f.write("blog-ghost-smtp:keep-me\n")

        code, output = self.run_main("--revoke")

        self.assertEqual(code, 0)
        self.assertEqual(self.fake.app_passwords["a1"], [{"id": "other", "description": "something-else"}])
        with open(self.creds, encoding="utf-8") as f:
            self.assertEqual(f.read(), "blog-ghost-smtp:keep-me\n")
        self.assertEqual(os.stat(self.creds).st_mode & 0o777, 0o600)
        self.assertIn("destroyed 1 app password(s), removed local record", output)
        self.assertNotIn(SECRET, output)

    def test_revoke_then_provision_mints_a_fresh_credential(self):
        self.run_main()
        self.run_main("--revoke")

        code, _ = self.run_main()

        self.assertEqual(code, 0)
        with open(self.creds, encoding="utf-8") as f:
            self.assertEqual(f.read(), f"collector-smtp:{SECRET}\n")

    def test_revoke_with_nothing_provisioned_is_a_no_op(self):
        code, output = self.run_main("--revoke")

        self.assertEqual(code, 0)
        self.assertIn("destroyed 0 app password(s), found no local record", output)

    def test_a_rejected_domain_check_never_relaxes_the_exact_match(self):
        self.fake.reject_writes_to = "MtaStageMail"

        with self.assertRaises(RuntimeError):
            self.run_main()
        self.assertEqual(self.fake.writes, ["SenderAuth", "MtaStageMail"])
        self.assertEqual(self.fake.singletons["MtaStageAuth"]["mustMatchSender"], {"match": {}, "else": "true"})
        self.restart.assert_not_called()

    def test_a_read_back_that_differs_from_what_was_written_fails_loudly(self):
        self.fake.drop_writes_to = "MtaStageAuth"

        with self.assertRaises(RuntimeError):
            self.run_main()

    def test_a_read_back_of_the_signing_rule_that_differs_fails_loudly(self):
        self.fake.drop_writes_to = "SenderAuth"

        with self.assertRaises(RuntimeError):
            self.run_main()

    def test_an_unrecognised_signing_rule_stops_everything_before_any_write(self):
        for current in ({"match": {}, "else": "false"}, None, "true"):
            with self.subTest(current=current):
                self.fake.writes.clear()
                if current is None:
                    self.fake.singletons["SenderAuth"].pop("dkimSignDomain")
                else:
                    self.fake.singletons["SenderAuth"]["dkimSignDomain"] = current

                with self.assertRaises(pc.Refused):
                    self.run_main()
                self.assertEqual(self.fake.writes, [])

    def test_an_unrecognised_sender_then_stops_everything_before_any_write(self):
        self.fake.singletons["MtaStageMail"]["isSenderAllowed"] = {
            "match": {"0": {"if": f"authenticated_as == '{ADDRESS}'", "then": "true"}},
            "else": pc.DEFAULT_IS_SENDER_ALLOWED,
        }

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])

    def test_the_platform_domain_with_no_parent_key_is_refused_before_any_write(self):
        self.fake.signatures = []

        with self.assertRaises(pc.Refused) as caught:
            self.run_main()
        self.assertIn("provision_sending_domain.py", str(caught.exception))
        self.assertEqual(self.fake.writes, [])

    def test_two_active_parent_keys_are_refused_before_any_write(self):
        self.fake.signatures.append({"id": "k2", "domainId": "d2", "selector": "bl2", "stage": "active"})

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])

    def test_a_parent_key_under_another_selector_is_refused_before_any_write(self):
        self.fake.signatures = [{"id": "k1", "domainId": "d2", "selector": "other", "stage": "active"}]

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])

    def test_a_missing_parent_domain_is_refused_before_any_write(self):
        self.fake.domains = [d for d in self.fake.domains if d["name"] != pc.COLLECTOR_PARENT_DOMAIN]

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])

    def marker_exists(self):
        return os.path.lexists(self.marker)

    def test_a_failed_restart_leaves_the_marker_and_a_rerun_restarts_and_succeeds(self):
        self.restart.side_effect = [subprocess.CalledProcessError(1, "docker"), None]

        with self.assertRaises(subprocess.CalledProcessError):
            self.run_main()
        self.assertTrue(self.marker_exists())

        code, output = self.run_main()

        self.assertEqual(code, 0)
        self.assertEqual(self.restart.call_count, 2)
        self.assertIn("provision_collector_submission_credential: restarted stalwart", output)
        self.assertIn("sender scope stored", output)
        self.assertFalse(self.marker_exists())

    def test_a_server_that_does_not_answer_after_the_restart_keeps_the_marker(self):
        with mock.patch.object(pc.configure_stalwart, "_wait_for_stalwart_ready",
                               side_effect=RuntimeError("no answer")):
            with self.assertRaises(RuntimeError):
                self.run_main()
        self.assertTrue(self.marker_exists())

        code, output = self.run_main()

        self.assertEqual(code, 0)
        self.assertIn("provision_collector_submission_credential: restarted stalwart", output)
        self.assertFalse(self.marker_exists())

    def test_a_crash_after_the_last_write_restarts_on_the_next_run(self):
        real = pc._set_singleton

        def crash_after_the_last_write(auth, object_type, patch):
            real(auth, object_type, patch)
            if object_type == "MtaStageAuth":
                raise RuntimeError("simulated crash")

        with mock.patch.object(pc, "_set_singleton", crash_after_the_last_write):
            with self.assertRaises(RuntimeError):
                self.run_main()
        self.assertTrue(self.marker_exists())
        self.restart.assert_not_called()

        self.fake.writes.clear()
        code, output = self.run_main()

        self.assertEqual(code, 0)
        self.restart.assert_called_once()
        self.assertIn("provision_collector_submission_credential: restarted stalwart", output)
        self.assertEqual(set(self.fake.writes) & {"SenderAuth", "MtaStageMail", "MtaStageAuth"}, set())
        self.assertFalse(self.marker_exists())

    def test_a_clean_run_leaves_no_marker(self):
        self.run_main()

        self.assertFalse(self.marker_exists())

    def test_the_marker_exists_before_the_first_rule_write(self):
        seen = []
        real = self.fake.__call__

        def tracking(auth, method, args):
            if method == "x:SenderAuth/set":
                seen.append(self.marker_exists())
            return real(auth, method, args)

        with mock.patch.object(pc.configure_stalwart, "_jmap_call", tracking):
            self.run_main()

        self.assertEqual(seen, [True])

    def test_a_dry_run_writes_no_marker_and_says_a_restart_is_owed(self):
        code, output = self.run_main("--dry-run")

        self.assertEqual(code, 0)
        self.assertFalse(self.marker_exists())
        self.assertIn("; restart stalwart", output)

    def test_a_dry_run_with_a_marker_present_says_a_restart_is_owed(self):
        self.run_main()
        self.fake.writes.clear()
        self.restart.reset_mock()
        with open(self.marker, "w", encoding="utf-8"):
            pass

        code, output = self.run_main("--dry-run")

        self.assertEqual(code, 0)
        self.assertEqual(self.fake.writes, [])
        self.restart.assert_not_called()
        self.assertTrue(self.marker_exists())
        self.assertIn("would restart stalwart", output)

    def test_a_marker_that_cannot_be_created_means_zero_writes(self):
        blocked = os.path.join(self.tmp.name, "missing", "restart-owed")

        with mock.patch.object(pc, "RESTART_OWED_PATH", blocked):
            with self.assertRaises(pc.Refused):
                self.run_main()
        self.assertEqual(self.fake.writes, [])
        self.restart.assert_not_called()

    def test_a_link_in_the_marker_place_is_refused_before_any_write(self):
        target = os.path.join(self.tmp.name, "elsewhere")
        with open(target, "w", encoding="utf-8"):
            pass
        os.symlink(target, self.marker)

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])
        self.restart.assert_not_called()

        os.remove(self.marker)
        self.run_main()
        os.symlink(target, self.marker)
        self.fake.writes.clear()

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])
        self.restart.assert_called_once()

    def test_revoke_leaves_the_marker_as_it_is(self):
        with open(self.marker, "w", encoding="utf-8"):
            pass

        self.run_main("--revoke")

        self.assertTrue(self.marker_exists())

    def test_a_parent_whose_only_bl_key_is_pending_is_refused_before_any_write(self):
        self.fake.signatures = [{"id": "k1", "domainId": "d2", "selector": "bl", "stage": "pending"}]

        with self.assertRaises(pc.Refused):
            self.run_main()
        self.assertEqual(self.fake.writes, [])

    def test_an_active_key_of_another_domain_beside_the_parents_key_is_not_counted(self):
        self.fake.signatures.append({"id": "k9", "domainId": "d0", "selector": "other", "stage": "active"})

        code, _ = self.run_main()

        self.assertEqual(code, 0)
        self.assertEqual(
            self.fake.writes, ["SenderAuth", "MtaStageMail", "MtaStageAuth", "Account", "AppPassword"]
        )


if __name__ == "__main__":
    unittest.main()
