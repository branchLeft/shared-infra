#!/usr/bin/env python3
"""Unit tests for provision_mailboxes.py. See test_provision_mailboxes.comments.md, block 1.
Run with: python3 -m unittest discover -s mail/provision -p 'test_*.py' -v
"""
import io
import os
import tempfile
import pathlib
import unittest
from unittest import mock

import provision_collector_submission_credential as pc
import provision_mailboxes as pm
from provision_mailboxes import (
    FORWARD_TARGET,
    MAILBOXES,
    ROLE_ADDRESSES,
    build_account_create_args,
    missing_mailboxes,
    plan_sieve_action,
    resolve_mailbox_secret,
    sieve_script_contents,
)


class MailboxesAndRoleAddressesTests(unittest.TestCase):
    def test_rob_is_a_mailbox_but_not_a_role_address(self):
        self.assertIn("rob", MAILBOXES)
        self.assertNotIn("rob", ROLE_ADDRESSES)

    def test_every_role_address_is_also_a_mailbox(self):
        for role in ROLE_ADDRESSES:
            self.assertIn(role, MAILBOXES)

    def test_exactly_twelve_mailboxes_ten_role_addresses(self):
        self.assertEqual(len(MAILBOXES), 12)
        self.assertEqual(len(ROLE_ADDRESSES), 10)

    def test_alerts_and_noreply_are_main_domain_mailboxes(self):
        self.assertIn("alerts", MAILBOXES)
        self.assertIn("noreply", MAILBOXES)

    def test_a_missing_system_mailbox_is_created_and_a_present_one_is_not(self):
        existing = set(MAILBOXES) - {"alerts", "noreply"}
        self.assertEqual(missing_mailboxes(MAILBOXES, existing), ["alerts", "noreply"])
        self.assertEqual(missing_mailboxes(MAILBOXES, set(MAILBOXES)), [])

    def test_the_return_path_is_on_a_collector_sending_domain_with_no_forward(self):
        self.assertIn(pm.RETURN_PATH_DOMAIN, pc.COLLECTOR_SENDING_DOMAINS)
        self.assertEqual(pm.RETURN_PATH_DOMAIN, pc.COLLECTOR_ACCOUNT_DOMAIN)
        self.assertEqual(pm.RETURN_PATH_MAILBOX, "outcomes")
        self.assertNotIn(pm.RETURN_PATH_MAILBOX, MAILBOXES)
        self.assertNotIn(pm.RETURN_PATH_MAILBOX, ROLE_ADDRESSES)


class ReturnPathMainTests(unittest.TestCase):
    """outcomes@ on the collector domain: created when missing, left untouched when present."""

    MAIN_ID = "main-id"
    RETURN_ID = "return-id"

    def _run_main(self, return_existing):
        def domain_id(auth, name):
            return {pm.MAIL_DOMAIN: self.MAIN_ID, pm.RETURN_PATH_DOMAIN: self.RETURN_ID}[name]

        def existing_names(auth, domain):
            if domain == self.RETURN_ID:
                return dict(return_existing)
            return {m: f"id-{m}" for m in MAILBOXES}

        with mock.patch.object(pm, "_load_admin_credentials", return_value=("admin", "s")), \
             mock.patch.object(pm, "_get_domain_id", side_effect=domain_id), \
             mock.patch.object(pm, "_get_existing_account_names", side_effect=existing_names), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
             mock.patch.object(pm, "_record_mailbox_secret") as record, \
             mock.patch.object(pm, "_create_account", return_value="new-id") as create, \
             mock.patch.object(pm, "_reconcile_role_sieve_script", return_value=False):
            result = pm.main()
        return result, record, create

    def test_a_missing_outcomes_is_created_on_the_collector_domain(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            result, record, create = self._run_main(return_existing={})
        self.assertEqual(result, 0)
        self.assertEqual(create.call_count, 1)
        _, local, args = create.call_args.args
        self.assertEqual(local, "outcomes")
        self.assertEqual(args["domainId"], self.RETURN_ID)
        self.assertEqual(record.call_args.args[0], "outcomes@trypublicpress.co.uk")

    def test_a_present_outcomes_is_left_untouched(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            result, record, create = self._run_main(return_existing={"outcomes": "x"})
        self.assertEqual(result, 0)
        create.assert_not_called()
        record.assert_not_called()

    def test_from_scratch_an_absent_return_path_domain_skips_it_and_the_run_goes_on(self):
        # A rebuilt host: trypublicpress.co.uk has no Domain object yet. The main-domain mailboxes
        # and every role forward still run, nothing is created on the absent domain, and the run exits 0.
        sieve_locals = []

        def domain_id(auth, name):
            if name == pm.MAIL_DOMAIN:
                return self.MAIN_ID
            raise pm.DomainAbsent(name)

        def sieve(auth, local, account_id, domain=None):
            sieve_locals.append(local)
            return False

        with mock.patch("sys.stdout", new_callable=io.StringIO) as out, \
             mock.patch.object(pm, "_load_admin_credentials", return_value=("admin", "s")), \
             mock.patch.object(pm, "_get_domain_id", side_effect=domain_id), \
             mock.patch.object(pm, "_get_existing_account_names", return_value={}), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
             mock.patch.object(pm, "_record_mailbox_secret") as record, \
             mock.patch.object(pm, "_create_account", return_value="new-id") as create, \
             mock.patch.object(pm, "_reconcile_role_sieve_script", side_effect=sieve):
            result = pm.main()

        self.assertEqual(result, 0)
        created = [c.args[1] for c in create.call_args_list]
        self.assertEqual(sorted(created), sorted(MAILBOXES))
        self.assertNotIn("outcomes", created)
        self.assertFalse(any("outcomes" in c.args[0] for c in record.call_args_list))
        self.assertEqual(sieve_locals, list(ROLE_ADDRESSES))
        self.assertIn("skipped outcomes@trypublicpress.co.uk", out.getvalue())

    def test_dmarc_is_a_mailbox_and_not_a_role_address(self):
        # The owner's ruling on DMARC reports: they are kept apart from
        # people's mail, and rob@ is not on the path. A role address gets a
        # copy-forward to rob@; dmarc@ must not.
        self.assertIn("dmarc", MAILBOXES)
        self.assertNotIn("dmarc", ROLE_ADDRESSES)

    def test_forward_target_is_rob_at_the_mail_domain(self):
        self.assertEqual(FORWARD_TARGET, "rob@branchleft.co.uk")


class SieveScriptContentsTests(unittest.TestCase):
    def test_uses_copy_modifier_not_a_plain_redirect(self):
        # The distinction that matters here: a plain `redirect`
        # (no :copy) suppresses the implicit keep, so the role mailbox would
        # never see its own mail -- :copy is what keeps both deliveries.
        script = sieve_script_contents("rob@branchleft.co.uk")
        self.assertIn(':copy "rob@branchleft.co.uk"', script)
        self.assertNotIn('redirect "rob@branchleft.co.uk"', script)

    def test_declares_the_copy_extension(self):
        script = sieve_script_contents("rob@branchleft.co.uk")
        self.assertIn('require ["copy"]', script)

    def test_is_parameterised_on_the_forward_target(self):
        script = sieve_script_contents("someone-else@example.com")
        self.assertIn("someone-else@example.com", script)
        self.assertNotIn("rob@branchleft.co.uk", script)


class BuildAccountCreateArgsTests(unittest.TestCase):
    def test_sets_type_user_and_the_given_name_and_domain(self):
        args = build_account_create_args("contact", "d1", "hunter2-but-actually-random")

        self.assertEqual(args["@type"], "User")
        self.assertEqual(args["name"], "contact")
        self.assertEqual(args["domainId"], "d1")

    def test_credentials_is_an_index_keyed_object_not_a_json_array(self):
        # Serialises as {"0": ...}, not a JSON array (Stalwart's registry List<T>).
        args = build_account_create_args("contact", "d1", "s3cr3t")

        self.assertIsInstance(args["credentials"], dict)
        self.assertIn("0", args["credentials"])
        self.assertEqual(args["credentials"]["0"]["@type"], "Password")
        self.assertEqual(args["credentials"]["0"]["secret"], "s3cr3t")

    def test_only_one_credential_is_set(self):
        args = build_account_create_args("contact", "d1", "s3cr3t")

        self.assertEqual(len(args["credentials"]), 1)

    def test_no_roles_or_permissions_are_set(self):
        # Left unset on purpose: Stalwart's UserAccount::default() is already a plain, non-admin user.
        args = build_account_create_args("contact", "d1", "s3cr3t")

        self.assertNotIn("roles", args)
        self.assertNotIn("permissions", args)


class MissingMailboxesTests(unittest.TestCase):
    def test_all_missing_when_none_exist(self):
        result = missing_mailboxes(MAILBOXES, set())

        self.assertEqual(result, list(MAILBOXES))

    def test_none_missing_when_all_exist(self):
        result = missing_mailboxes(MAILBOXES, set(MAILBOXES))

        self.assertEqual(result, [])

    def test_only_the_absent_ones_are_returned_in_order(self):
        existing = {"rob", "sales"}

        result = missing_mailboxes(MAILBOXES, existing)

        # Derived, not transcribed: this asserts the function's promise --
        # MAILBOXES minus what exists, in MAILBOXES order -- rather than
        # re-listing the constant, which made it a change-detector that every
        # new mailbox had to edit.
        self.assertEqual(result, [m for m in MAILBOXES if m not in existing])

    def test_unrelated_existing_accounts_are_ignored(self):
        # Only membership is checked, so unrelated names (admin, other domains) are harmless.
        existing = {"rob", "admin", "postmaster"}

        result = missing_mailboxes(MAILBOXES, existing)

        self.assertEqual(result, [m for m in MAILBOXES if m not in existing])


class PlanSieveActionTests(unittest.TestCase):
    TARGET = 'require ["copy"];\nredirect :copy "rob@branchleft.co.uk";\n'

    def test_no_existing_script_is_a_create(self):
        self.assertEqual(plan_sieve_action(None, self.TARGET), "create")

    def test_matching_content_already_active_is_a_no_op(self):
        existing = {"id": "s1", "isActive": True, "contents": self.TARGET}

        self.assertEqual(plan_sieve_action(existing, self.TARGET), "none")

    def test_matching_content_but_inactive_is_an_activate(self):
        # The exact scenario an operator manually deactivating a script (or
        # activating a different one) via the webadmin would leave behind --
        # must be caught and fixed, not treated as "close enough".
        existing = {"id": "s1", "isActive": False, "contents": self.TARGET}

        self.assertEqual(plan_sieve_action(existing, self.TARGET), "activate")

    def test_drifted_content_is_an_update_even_if_active(self):
        # e.g. someone hand-edited the forward target, or an older version
        # of this script wrote a plain `redirect` without :copy.
        existing = {
            "id": "s1",
            "isActive": True,
            "contents": 'redirect "someone-else@branchleft.co.uk";\n',
        }

        self.assertEqual(plan_sieve_action(existing, self.TARGET), "update")

    def test_drifted_content_and_inactive_is_still_an_update_not_an_activate(self):
        # Content correctness takes priority -- reactivating stale content
        # would leave the wrong script live.
        existing = {
            "id": "s1",
            "isActive": False,
            "contents": "redirect \"nowhere@example.com\";\n",
        }

        self.assertEqual(plan_sieve_action(existing, self.TARGET), "update")


class ResolveMailboxSecretTests(unittest.TestCase):
    """A secret already on disk for a mailbox is reused, never regenerated (see _reconcile_accounts)."""

    def test_reuses_a_recorded_secret_instead_of_generating_a_new_one(self):
        recorded = {"contact": "already-on-disk-from-a-previous-attempt"}
        generate_calls = []

        def generate():
            generate_calls.append(1)
            return "should-never-be-used"

        secret = resolve_mailbox_secret("contact", recorded, generate)

        self.assertEqual(secret, "already-on-disk-from-a-previous-attempt")
        self.assertEqual(generate_calls, [])

    def test_generates_a_fresh_secret_when_none_is_recorded(self):
        secret = resolve_mailbox_secret("info", {}, lambda: "freshly-generated")

        self.assertEqual(secret, "freshly-generated")

    def test_only_the_matching_local_parts_recorded_secret_is_returned(self):
        recorded = {"sales": "sales-secret", "info": "info-secret"}

        self.assertEqual(resolve_mailbox_secret("sales", recorded, lambda: "new"), "sales-secret")
        self.assertEqual(resolve_mailbox_secret("complaints", recorded, lambda: "new"), "new")


class LoadRecordedSecretsTests(unittest.TestCase):
    def test_missing_file_is_an_empty_dict(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(pm, "MAILBOX_CREDENTIALS_PATH", os.path.join(tmp, "nope")):
                self.assertEqual(pm._load_recorded_secrets(), {})

    def test_parses_one_local_colon_secret_pair_per_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "creds")
            with open(path, "w", encoding="utf-8") as f:
                f.write("rob:secret-one\ncontact:secret-two\n")
            with mock.patch.object(pm, "MAILBOX_CREDENTIALS_PATH", path):
                self.assertEqual(
                    pm._load_recorded_secrets(), {"rob": "secret-one", "contact": "secret-two"}
                )

    def test_a_secret_containing_a_colon_is_preserved_whole(self):
        # secrets.token_urlsafe never emits ':', but a hand-edited or
        # differently-generated value might -- split(":", 1) is what makes
        # that safe.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "creds")
            with open(path, "w", encoding="utf-8") as f:
                f.write("rob:has:a:colon\n")
            with mock.patch.object(pm, "MAILBOX_CREDENTIALS_PATH", path):
                self.assertEqual(pm._load_recorded_secrets(), {"rob": "has:a:colon"})

    def test_blank_lines_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "creds")
            with open(path, "w", encoding="utf-8") as f:
                f.write("rob:secret-one\n\n\ncontact:secret-two\n")
            with mock.patch.object(pm, "MAILBOX_CREDENTIALS_PATH", path):
                self.assertEqual(
                    pm._load_recorded_secrets(), {"rob": "secret-one", "contact": "secret-two"}
                )


class ReconcileAccountsOrderingTests(unittest.TestCase):
    """Orchestration of _reconcile_accounts, tested against a fake JMAP layer.
    See test_provision_mailboxes.comments.md, block 2.
    """

    ADMIN_AUTH = ("admin", "admin-secret-not-real")
    DOMAIN_ID = "d1"

    def setUp(self):
        # _reconcile_accounts prints a status line per mailbox -- silence it
        # so test output stays readable; the prints themselves are the
        # untested, non-branching stdlib-only I/O layer described above.
        patcher = mock.patch("sys.stdout", new_callable=io.StringIO)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_secret_is_recorded_before_the_create_call_uses_it(self):
        call_order = []

        def fake_record(local, secret):
            call_order.append(("record", local, secret))

        def fake_create(auth, local, create_args):
            call_order.append(("create", local, create_args["credentials"]["0"]["secret"]))
            return f"id-{local}"

        with mock.patch.object(pm, "_get_existing_account_names", return_value={}), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
             mock.patch.object(pm, "_record_mailbox_secret", side_effect=fake_record), \
             mock.patch.object(pm, "_create_account", side_effect=fake_create), \
             mock.patch.object(pm.secrets, "token_urlsafe", return_value="brand-new-secret"):
            account_ids = pm._reconcile_accounts(self.ADMIN_AUTH, self.DOMAIN_ID)

        by_local: dict[str, dict[str, str]] = {}
        order_within_local: dict[str, list[str]] = {}
        for kind, local, secret in call_order:
            by_local.setdefault(local, {})[kind] = secret
            order_within_local.setdefault(local, []).append(kind)

        for local in MAILBOXES:
            self.assertEqual(order_within_local[local], ["record", "create"])
            # the exact same secret that was written to disk is the one sent
            # in the create call -- not a second, independently-generated one
            self.assertEqual(by_local[local]["record"], by_local[local]["create"])
            self.assertEqual(account_ids[local], f"id-{local}")

    def test_secret_is_persisted_even_if_the_create_call_then_fails(self):
        # The exact scenario this fix closes: the create call raises (lost
        # response, crashed process, etc.) -- the secret must already be on
        # disk by that point, not lost with it.
        recorded_calls = []

        def fake_record(local, secret):
            recorded_calls.append((local, secret))

        def fake_create(auth, local, create_args):
            raise RuntimeError("simulated: response never arrived")

        with mock.patch.object(pm, "_get_existing_account_names", return_value={}), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
             mock.patch.object(pm, "_record_mailbox_secret", side_effect=fake_record), \
             mock.patch.object(pm, "_create_account", side_effect=fake_create), \
             mock.patch.object(pm.secrets, "token_urlsafe", return_value="s"):
            with self.assertRaises(RuntimeError):
                pm._reconcile_accounts(self.ADMIN_AUTH, self.DOMAIN_ID)

        # the first mailbox in MAILBOXES order was attempted, and its secret
        # reached disk before the (failing) create call ran
        self.assertEqual(recorded_calls, [(MAILBOXES[0], "s")])

    def test_a_secret_already_on_disk_is_reused_not_regenerated_and_not_rewritten(self):
        # The specific case the review asked to be pinned: secret file
        # already has an entry for this mailbox, the account doesn't exist
        # yet (e.g. a create-then-crash-then-retry). "rob" has a recorded
        # secret; the rest of MAILBOXES don't.
        record_calls = []

        def fake_record(local, secret):
            record_calls.append((local, secret))

        create_secrets = {}

        def fake_create(auth, local, create_args):
            create_secrets[local] = create_args["credentials"]["0"]["secret"]
            return f"id-{local}"

        generated = []

        def fake_generate(*_args, **_kwargs):
            # side_effect for secrets.token_urlsafe(32) -- must accept the
            # positional length argument it's actually called with.
            value = f"freshly-generated-{len(generated)}"
            generated.append(value)
            return value

        with mock.patch.object(pm, "_get_existing_account_names", return_value={}), \
             mock.patch.object(
                 pm, "_load_recorded_secrets", return_value={"rob": "already-on-disk"}
             ), \
             mock.patch.object(pm, "_record_mailbox_secret", side_effect=fake_record), \
             mock.patch.object(pm, "_create_account", side_effect=fake_create), \
             mock.patch.object(pm.secrets, "token_urlsafe", side_effect=fake_generate):
            pm._reconcile_accounts(self.ADMIN_AUTH, self.DOMAIN_ID)

        # rob's already-recorded secret was sent as-is, and never re-recorded
        self.assertEqual(create_secrets["rob"], "already-on-disk")
        self.assertNotIn("rob", [local for local, _ in record_calls])

        # the rest, without a recorded secret, each got a freshly generated
        # one, which was recorded exactly once
        for local in MAILBOXES:
            if local == "rob":
                continue
            self.assertEqual(create_secrets[local], generated[generated.index(create_secrets[local])])
            self.assertIn((local, create_secrets[local]), record_calls)
        self.assertEqual(len(generated), len(MAILBOXES) - 1)

    def test_no_missing_mailboxes_makes_no_secret_or_create_calls(self):
        with mock.patch.object(
            pm, "_get_existing_account_names", return_value=dict.fromkeys(MAILBOXES, "existing-id")
        ), mock.patch.object(pm, "_load_recorded_secrets", return_value={}), mock.patch.object(
            pm, "_record_mailbox_secret"
        ) as record_mock, mock.patch.object(pm, "_create_account") as create_mock:
            account_ids = pm._reconcile_accounts(self.ADMIN_AUTH, self.DOMAIN_ID)

        record_mock.assert_not_called()
        create_mock.assert_not_called()
        self.assertEqual(set(account_ids), set(MAILBOXES))


class MainOrchestrationTests(unittest.TestCase):
    """main()'s call order and error propagation, against a fully faked
    module surface -- no network, no filesystem.
    """

    def setUp(self):
        patcher = mock.patch("sys.stdout", new_callable=io.StringIO)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_calls_each_stage_in_order_and_returns_zero(self):
        calls = []

        def fake_load_admin_credentials():
            calls.append("load_admin_credentials")
            return ("admin", "secret")

        def fake_get_domain_id(auth, domain_name):
            calls.append("get_domain_id")
            return "d1"

        def fake_reconcile_accounts(auth, domain_id, mailboxes=None, domain=None):
            calls.append("reconcile_accounts")
            return {local: f"id-{local}" for local in MAILBOXES}

        def fake_reconcile_role_sieve_script(auth, local, account_id):
            calls.append(f"reconcile_sieve:{local}")
            return False

        with mock.patch.object(pm, "_load_admin_credentials", side_effect=fake_load_admin_credentials), \
             mock.patch.object(pm, "_get_domain_id", side_effect=fake_get_domain_id), \
             mock.patch.object(pm, "_reconcile_accounts", side_effect=fake_reconcile_accounts), \
             mock.patch.object(
                 pm, "_reconcile_role_sieve_script", side_effect=fake_reconcile_role_sieve_script
             ):
            result = pm.main()

        self.assertEqual(result, 0)
        self.assertEqual(
            calls,
            ["load_admin_credentials", "get_domain_id", "reconcile_accounts",
             "get_domain_id", "reconcile_accounts"]
            + [f"reconcile_sieve:{local}" for local in ROLE_ADDRESSES],
        )

    def test_a_failure_reconciling_accounts_propagates_and_skips_sieve_scripts(self):
        sieve_mock_calls = []

        with mock.patch.object(pm, "_load_admin_credentials", return_value=("admin", "s")), \
             mock.patch.object(pm, "_get_domain_id", return_value="d1"), \
             mock.patch.object(
                 pm, "_reconcile_accounts", side_effect=RuntimeError("simulated failure")
             ), \
             mock.patch.object(
                 pm,
                 "_reconcile_role_sieve_script",
                 side_effect=lambda *a: sieve_mock_calls.append(a),
             ):
            with self.assertRaises(RuntimeError):
                pm.main()

        self.assertEqual(sieve_mock_calls, [])


class OneRedirectPerScriptTests(unittest.TestCase):
    """Stalwart silently drops a second `redirect` in an untrusted Sieve script (maxRedirects 1), so assert the count here."""

    def test_the_rendered_script_carries_exactly_one_redirect(self):
        self.assertEqual(sieve_script_contents(FORWARD_TARGET).count("redirect"), 1)


class CredentialLabelUniquenessTests(unittest.TestCase):
    """Every wrapper's CREDENTIAL_LABEL must be distinct.
    See test_provision_mailboxes.comments.md, block 3.
    """

    def _labels(self):
        directory = pathlib.Path(__file__).resolve().parent
        labels = {}
        for script in sorted(directory.glob("*.sh")):
            for line in script.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if stripped.startswith("CREDENTIAL_LABEL="):
                    labels.setdefault(stripped.split("=", 1)[1].strip().rstrip("\\").strip(), []).append(
                        script.name
                    )
        return labels

    def test_the_wrapper_scripts_were_actually_found(self):
        """A glob that matched nothing would pass the uniqueness test below."""
        self.assertGreaterEqual(len(self._labels()), 3)

    def test_no_two_wrappers_share_a_credential_label(self):
        duplicates = {
            label: scripts for label, scripts in self._labels().items() if len(scripts) > 1
        }

        self.assertEqual(duplicates, {}, f"duplicate CREDENTIAL_LABELs: {duplicates}")

    def test_alertmanager_has_its_own_label(self):
        self.assertIn("alerting-submission", self._labels())


class DmarcMailboxTests(unittest.TestCase):
    """dmarc@ gets DMARC reports only, with no copy-forward to rob@ (owner ruling).
    Forwarding follows ROLE_ADDRESSES alone, so main() reconciles role addresses and no others."""

    def test_main_reconciles_a_forwarding_script_for_role_addresses_only(self):
        sieve_locals = []
        with mock.patch.object(pm, "_load_admin_credentials", return_value=("admin", "s")), \
             mock.patch.object(pm, "_get_domain_id", return_value="d1"), \
             mock.patch.object(pm, "_reconcile_accounts", return_value={m: f"id-{m}" for m in MAILBOXES}), \
             mock.patch.object(
                 pm, "_reconcile_role_sieve_script",
                 side_effect=lambda auth, local, account_id: sieve_locals.append(local) or False,
             ), \
             mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(pm.main(), 0)
        self.assertEqual(sieve_locals, list(ROLE_ADDRESSES))
        self.assertNotIn("dmarc", sieve_locals)


BLOG = "blog.branchleft.co.uk"
WEDDING = "robertandadele2026.co.uk"


class TargetedRunValidationTests(unittest.TestCase):
    """`--domain D --only L`: the closed domain set and strict local part stop a mailbox minted where nobody listed."""

    def test_neither_flag_is_the_default_run(self):
        self.assertIsNone(pm.validate_target(None, None))

    def test_both_flags_with_an_allowed_pair_is_accepted(self):
        self.assertIsNone(pm.validate_target(BLOG, "hello"))
        self.assertIsNone(pm.validate_target("branchleft.co.uk", "rob"))
        self.assertIsNone(pm.validate_target(BLOG, "a" * 32))

    def test_one_flag_alone_is_refused(self):
        self.assertIsNotNone(pm.validate_target(BLOG, None))
        self.assertIsNotNone(pm.validate_target(None, "hello"))

    def test_a_domain_outside_the_allowed_set_is_refused(self):
        for domain in (
            "example.com",
            "publicpress.co.uk",
            "demo.trypublicpress.co.uk",
            "co.uk",
            "x.blog.branchleft.co.uk",
            "blog.branchleft.co.uk.evil.example",
            "evilbranchleft.co.uk",
            "BLOG.branchleft.co.uk",
            "blog.branchleft.co.uk\n",
            " blog.branchleft.co.uk",
            "",
        ):
            with self.subTest(domain=domain):
                self.assertIsNotNone(pm.validate_target(domain, "hello"))

    def test_a_local_part_outside_the_pattern_is_refused(self):
        for local in (
            "",
            "Hello",
            "1hello",
            "he llo",
            "he-llo",
            "he_llo",
            "he.llo",
            "he/llo",
            "../hello",
            "hello@branchleft.co.uk",
            "hello\n",
            "hello\nrob",
            "a" * 33,
            "h\u00e9llo",
        ):
            with self.subTest(local=local):
                self.assertIsNotNone(pm.validate_target(BLOG, local))

    def test_every_existing_mailbox_name_matches_the_pattern(self):
        for local in MAILBOXES:
            self.assertIsNone(pm.validate_target("branchleft.co.uk", local))

    def test_the_allowed_set_is_exactly_the_two_domains(self):
        self.assertEqual(pm.ALLOWED_DOMAINS, ("branchleft.co.uk", BLOG, WEDDING))


class ParseArgsTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch("sys.stderr", new_callable=io.StringIO)
        self.stderr = patcher.start()
        self.addCleanup(patcher.stop)

    def test_no_arguments_is_the_default_run(self):
        self.assertIsNone(pm.parse_args([]))

    def test_both_flags_return_the_pair(self):
        self.assertEqual(pm.parse_args(["--domain", BLOG, "--only", "hello"]), (BLOG, "hello"))

    def test_a_refused_pair_exits_2_and_says_nothing_was_written(self):
        for argv in (
            ["--domain", "example.com", "--only", "hello"],
            ["--domain", BLOG, "--only", "Hello"],
            ["--domain", BLOG],
            ["--only", "hello"],
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as caught:
                    pm.parse_args(argv)
                self.assertEqual(caught.exception.code, 2)
        self.assertIn("refused, nothing written", self.stderr.getvalue())

    def test_an_unknown_flag_exits_2(self):
        with self.assertRaises(SystemExit) as caught:
            pm.parse_args(["--everything"])
        self.assertEqual(caught.exception.code, 2)


class TargetedRunRefusalReachesNoCredentialTests(unittest.TestCase):
    """The pair is checked again in the run itself, before the admin
    credential is read or the API is called."""

    def test_a_bad_pair_reads_no_credential_and_makes_no_call(self):
        with mock.patch.object(pm, "_load_admin_credentials") as creds, \
             mock.patch.object(pm, "_get_domain_id") as domain_id, \
             mock.patch.object(pm, "_create_account") as create, \
             mock.patch("sys.stderr", new_callable=io.StringIO):
            for pair in (("example.com", "hello"), (BLOG, "Hello"), (BLOG, "x\ny")):
                with self.subTest(pair=pair):
                    self.assertEqual(pm.main(pair), 2)
        creds.assert_not_called()
        domain_id.assert_not_called()
        create.assert_not_called()


class TargetedRunTests(unittest.TestCase):
    """hello@blog.branchleft.co.uk end to end against a fake JMAP layer."""

    AUTH = ("admin", "admin-secret-not-real")

    def _run(self, existing=None, recorded=None, domain=BLOG, local="hello"):
        out = io.StringIO()
        err = io.StringIO()
        records, creates, domain_lookups, sieve = [], [], [], []

        def fake_create(auth, name, create_args):
            creates.append((name, create_args))
            return f"id-{name}"

        def fake_domain_id(auth, name):
            domain_lookups.append(name)
            return f"domain-id-for-{name}"

        def fake_sieve(auth, name, account_id, *rest):
            sieve.append((name, account_id, rest))
            return True

        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err), \
             mock.patch.object(pm, "_load_admin_credentials", return_value=self.AUTH), \
             mock.patch.object(pm, "_get_domain_id", side_effect=fake_domain_id), \
             mock.patch.object(pm, "_get_existing_account_names", return_value=existing or {}), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value=recorded or {}), \
             mock.patch.object(pm, "_record_mailbox_secret", side_effect=lambda k, s: records.append((k, s))), \
             mock.patch.object(pm, "_create_account", side_effect=fake_create), \
             mock.patch.object(pm, "_reconcile_role_sieve_script", side_effect=fake_sieve), \
             mock.patch.object(pm.secrets, "token_urlsafe", return_value="fresh-secret-not-real"):
            result = pm.main((domain, local))
        return result, out.getvalue(), err.getvalue(), records, creates, domain_lookups, sieve

    def test_creates_only_the_one_mailbox_on_the_given_domain(self):
        result, out, _err, _records, creates, lookups, _sieve = self._run()

        self.assertEqual(result, 0)
        self.assertEqual(lookups, [BLOG])
        self.assertEqual([name for name, _ in creates], ["hello"])
        self.assertEqual(creates[0][1]["domainId"], f"domain-id-for-{BLOG}")
        self.assertEqual(creates[0][1]["name"], "hello")
        self.assertIn(f"created mailbox hello@{BLOG} (id id-hello)", out)
        for local in MAILBOXES:
            self.assertNotIn(f"{local}@", out.replace(f"hello@{BLOG}", ""))

    def test_the_secret_is_recorded_under_the_full_address_before_the_create(self):
        _r, _out, _err, records, creates, *_ = self._run()

        self.assertEqual(records, [(f"hello@{BLOG}", "fresh-secret-not-real")])
        self.assertEqual(creates[0][1]["credentials"]["0"]["secret"], "fresh-secret-not-real")

    def test_a_main_domain_secret_for_the_same_local_part_is_not_reused(self):
        _r, _out, _err, records, creates, *_ = self._run(recorded={"hello": "belongs-to-the-main-domain"})

        self.assertEqual(creates[0][1]["credentials"]["0"]["secret"], "fresh-secret-not-real")
        self.assertEqual(records, [(f"hello@{BLOG}", "fresh-secret-not-real")])

    def test_a_secret_recorded_for_the_full_address_is_reused_not_rewritten(self):
        _r, _out, _err, records, creates, *_ = self._run(recorded={f"hello@{BLOG}": "from-a-lost-response"})

        self.assertEqual(creates[0][1]["credentials"]["0"]["secret"], "from-a-lost-response")
        self.assertEqual(records, [])

    def test_a_second_run_creates_and_records_nothing_and_says_no_op(self):
        result, out, _err, records, creates, *_ = self._run(existing={"hello": "existing-id"})

        self.assertEqual(result, 0)
        self.assertEqual(creates, [])
        self.assertEqual(records, [])
        self.assertIn("no-op", out)

    def test_no_secret_is_printed(self):
        _r, out, err, *_ = self._run(recorded={f"hello@{BLOG}": "from-a-lost-response"})
        _r, out2, err2, *_ = self._run()

        for text in (out, err, out2, err2):
            self.assertNotIn("from-a-lost-response", text)
            self.assertNotIn("fresh-secret-not-real", text)
            self.assertNotIn("admin-secret-not-real", text)

    def test_the_forwarding_script_is_reconciled_for_that_account_on_that_domain(self):
        *_, sieve = self._run()

        self.assertEqual(sieve, [("hello", "id-hello", (BLOG,))])

    def test_the_forward_target_stays_rob_at_the_main_domain(self):
        self.assertEqual(FORWARD_TARGET, "rob@branchleft.co.uk")
        self.assertNotIn(BLOG, FORWARD_TARGET)

    def test_rob_on_the_main_domain_gets_no_forwarding_script(self):
        *_, sieve = self._run(domain="branchleft.co.uk", local="rob")

        self.assertEqual(sieve, [])

    def test_a_role_address_on_the_main_domain_gets_one(self):
        *_, sieve = self._run(domain="branchleft.co.uk", local="blog")

        self.assertEqual([name for name, *_ in sieve], ["blog"])


class ForwardsToRobTests(unittest.TestCase):
    def test_main_domain_follows_role_addresses(self):
        for local in MAILBOXES:
            self.assertEqual(pm.forwards_to_rob(local, "branchleft.co.uk"), local in ROLE_ADDRESSES)

    def test_another_domain_always_forwards(self):
        self.assertTrue(pm.forwards_to_rob("hello", BLOG))


class RecordedSecretKeyTests(unittest.TestCase):
    def test_main_domain_keeps_the_bare_local_part(self):
        self.assertEqual(pm.recorded_secret_key("rob", "branchleft.co.uk"), "rob")

    def test_another_domain_uses_the_full_address(self):
        self.assertEqual(pm.recorded_secret_key("hello", BLOG), f"hello@{BLOG}")

    def test_the_full_address_round_trips_through_the_credentials_file_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "creds"
            path.write_text(f"rob:a\nhello@{BLOG}:b:with:colons\n", encoding="utf-8")
            with mock.patch.object(pm, "MAILBOX_CREDENTIALS_PATH", str(path)):
                self.assertEqual(
                    pm._load_recorded_secrets(), {"rob": "a", f"hello@{BLOG}": "b:with:colons"}
                )


class DefaultRunUnchangedTests(unittest.TestCase):
    """With neither flag the output is what it was before the flags existed.
    The golden text below was captured from the unmodified script."""

    def _run_default(self, existing):
        out = io.StringIO()

        with mock.patch("sys.stdout", out), \
             mock.patch.object(pm, "_load_admin_credentials", return_value=("admin", "s")), \
             mock.patch.object(pm, "_get_domain_id", return_value="d1") as domain_id, \
             mock.patch.object(pm, "_get_existing_account_names", return_value=existing), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
             mock.patch.object(pm, "_record_mailbox_secret"), \
             mock.patch.object(pm, "_create_account", side_effect=lambda a, n, c: f"id-{n}"), \
             mock.patch.object(pm, "_get_sieve_script", return_value=None), \
             mock.patch.object(pm, "_create_sieve_script"), \
             mock.patch.object(pm.secrets, "token_urlsafe", return_value="s"):
            result = pm.main()
        return result, out.getvalue(), domain_id

    def test_a_fresh_default_run_prints_exactly_the_old_lines(self):
        result, out, domain_id = self._run_default({})

        self.assertEqual(result, 0)
        domain_id.assert_any_call(("admin", "s"), "branchleft.co.uk")
        domain_id.assert_any_call(("admin", "s"), "trypublicpress.co.uk")
        self.assertEqual(domain_id.call_count, 2)
        expected = "".join(
            f"provision_mailboxes: created mailbox {local}@branchleft.co.uk (id id-{local})\n"
            for local in MAILBOXES
        ) + "provision_mailboxes: created mailbox outcomes@trypublicpress.co.uk (id id-outcomes)\n" + "".join(
            f"provision_mailboxes: created and activated the forwarding script for {local}@branchleft.co.uk\n"
            for local in ROLE_ADDRESSES
        )
        self.assertEqual(out, expected)

    def test_a_reconciled_default_run_prints_exactly_the_old_lines(self):
        existing = dict.fromkeys((*MAILBOXES, "outcomes"), "x")
        out = io.StringIO()
        script = {"id": "sid", "isActive": True, "blobId": "b"}
        with mock.patch("sys.stdout", out), \
             mock.patch.object(pm, "_load_admin_credentials", return_value=("admin", "s")), \
             mock.patch.object(pm, "_get_domain_id", return_value="d1"), \
             mock.patch.object(pm, "_get_existing_account_names", return_value=existing), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
             mock.patch.object(pm, "_get_sieve_script", return_value=script), \
             mock.patch.object(pm, "_download_blob", return_value=sieve_script_contents(FORWARD_TARGET)):
            result = pm.main()

        self.assertEqual(result, 0)
        expected = "provision_mailboxes: all mailboxes already exist, no-op\n" * 2 + "".join(
            f"provision_mailboxes: forwarding script for {local}@branchleft.co.uk already up to date, no-op\n"
            for local in ROLE_ADDRESSES
        ) + "provision_mailboxes: nothing left to reconcile\n"
        self.assertEqual(out.getvalue(), expected)


class CommandLineTests(unittest.TestCase):
    """The real script as a subprocess. A refused pair must exit 2 before the
    admin credential path (pointed at a file that does not exist, so a read
    would end in a traceback and exit 1) is touched."""

    SCRIPT = str(pathlib.Path(__file__).resolve().parent / "provision_mailboxes.py")

    def _run(self, *args):
        import subprocess
        import sys

        # Not -I: the script imports its sibling modules, which -I would hide from sys.path.
        # No bytecode next to the sources: the sibling import would write __pycache__ into this tree.
        env = {
            "PATH": os.environ.get("PATH", ""),
            "STALWART_CREDENTIALS_PATH": "/nonexistent/creds",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        return subprocess.run(
            [sys.executable, self.SCRIPT, *args],
            capture_output=True, text=True, env=env, timeout=30,
        )

    def test_a_domain_outside_the_set_exits_2_without_reading_credentials(self):
        proc = self._run("--domain", "example.com", "--only", "hello")

        self.assertEqual(proc.returncode, 2)
        self.assertIn("refused, nothing written", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_a_bad_local_part_exits_2_without_reading_credentials(self):
        proc = self._run("--domain", BLOG, "--only", "../hello")

        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)

    def test_one_flag_alone_exits_2(self):
        self.assertEqual(self._run("--only", "hello").returncode, 2)
        self.assertEqual(self._run("--domain", BLOG).returncode, 2)

    def test_return_path_only_with_a_domain_exits_2(self):
        proc = self._run("--return-path-only", "--domain", BLOG, "--only", "hello")

        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)

    def test_read_only_without_return_path_only_exits_2(self):
        proc = self._run("--read-only")

        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)


RETURN_PATH_SITES = "sites.publicpress.co.uk"
RETURN_PATH_COLLECTOR = "trypublicpress.co.uk"
RETURN_PATH_ADDRESSES = ("outcomes@trypublicpress.co.uk", "outcomes@sites.publicpress.co.uk")
RETURN_PATH_QUOTAS = {"maxDiskQuota": 209715200, "maxEmails": 20000}


class ReturnPathDomainsTests(unittest.TestCase):
    def test_the_return_path_domains_are_the_collector_domain_then_the_sites_domain(self):
        self.assertEqual(pm.RETURN_PATH_DOMAINS, (RETURN_PATH_COLLECTOR, RETURN_PATH_SITES))

    def test_the_default_run_return_path_domain_is_still_the_first(self):
        self.assertEqual(pm.RETURN_PATH_DOMAIN, pm.RETURN_PATH_DOMAINS[0])


class ReturnPathStatusTests(unittest.TestCase):
    """--return-path-only: one status per address, a create only for a missing one, nothing else touched."""

    AUTH = ("admin", "s")
    IDS = {pm.MAIL_DOMAIN: "main-id", RETURN_PATH_COLLECTOR: "try-id", RETURN_PATH_SITES: "sites-id"}

    def setUp(self):
        self.events = []
        self.calls = []

    def _run(self, existing=None, absent=(), read_only=False, recorded=None):
        existing = existing or {}

        def domain_id(auth, name):
            if name in absent:
                raise pm.DomainAbsent(name)
            return self.IDS[name]

        def existing_names(auth, domain_id):
            name = next(n for n, i in self.IDS.items() if i == domain_id)
            return {local: f"id-{local}" for local in existing.get(name, ())}

        def record(local, secret):
            self.events.append(("record", local))

        def jmap(auth, method, args, using=None):
            self.calls.append(method)
            if method != "x:Account/set":
                raise AssertionError(f"unexpected call {method}")
            self.events.append(("create", args["create"]["outcomes"]["domainId"]))
            return {"created": {"outcomes": {"id": "new-id"}}}

        with mock.patch.object(pm, "_get_domain_id", side_effect=domain_id), \
             mock.patch.object(pm, "_get_existing_account_names", side_effect=existing_names), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value=recorded or {}), \
             mock.patch.object(pm, "_record_mailbox_secret", side_effect=record), \
             mock.patch.object(pm, "_jmap_call", side_effect=jmap), \
             mock.patch.object(pm, "_reconcile_role_sieve_script") as sieve, \
             mock.patch("secrets.token_urlsafe", return_value="GENERATED"):
            statuses = pm._return_path_statuses(self.AUTH, read_only)
        sieve.assert_not_called()
        return statuses

    def test_a_missing_address_on_each_domain_is_created_after_its_secret_is_recorded(self):
        statuses = self._run()

        self.assertEqual(statuses, {RETURN_PATH_ADDRESSES[0]: "created", RETURN_PATH_ADDRESSES[1]: "created"})
        self.assertEqual(
            self.events,
            [
                ("record", "outcomes@trypublicpress.co.uk"),
                ("create", "try-id"),
                ("record", "outcomes@sites.publicpress.co.uk"),
                ("create", "sites-id"),
            ],
        )

    def test_a_present_address_is_left_untouched_and_the_other_is_still_made(self):
        statuses = self._run(existing={RETURN_PATH_COLLECTOR: ["outcomes"]})

        self.assertEqual(statuses[RETURN_PATH_ADDRESSES[0]], "present")
        self.assertEqual(statuses[RETURN_PATH_ADDRESSES[1]], "created")
        self.assertEqual(self.events, [("record", "outcomes@sites.publicpress.co.uk"), ("create", "sites-id")])

    def test_read_only_makes_no_set_call_and_writes_no_secret(self):
        statuses = self._run(read_only=True)

        self.assertEqual(statuses, {RETURN_PATH_ADDRESSES[0]: "would-create", RETURN_PATH_ADDRESSES[1]: "would-create"})
        self.assertEqual(self.calls, [])
        self.assertEqual(self.events, [])

    def test_an_absent_domain_is_named_and_nothing_is_created_on_it(self):
        statuses = self._run(absent=(RETURN_PATH_SITES,))

        self.assertEqual(statuses, {RETURN_PATH_ADDRESSES[0]: "created", RETURN_PATH_ADDRESSES[1]: "domain-absent"})
        self.assertNotIn(("create", "sites-id"), self.events)

    def test_a_recorded_secret_is_reused_not_generated(self):
        self._run(recorded={"outcomes@trypublicpress.co.uk": "KEPT"})

        self.assertNotIn(("record", "outcomes@trypublicpress.co.uk"), self.events)
        self.assertIn(("create", "try-id"), self.events)

    def test_a_rejected_create_raises_and_its_secret_was_already_recorded(self):
        recorded_before = []

        def record(local, secret):
            recorded_before.append(local)

        def jmap(auth, method, args, using=None):
            return {"notCreated": {"outcomes": {"type": "invalidProperties"}}}

        with mock.patch.object(pm, "_get_domain_id", return_value="try-id"), \
             mock.patch.object(pm, "_get_existing_account_names", return_value={}), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
             mock.patch.object(pm, "_record_mailbox_secret", side_effect=record), \
             mock.patch.object(pm, "_jmap_call", side_effect=jmap):
            with self.assertRaises(RuntimeError):
                pm._return_path_statuses(self.AUTH, False)
        self.assertEqual(recorded_before[0], "outcomes@trypublicpress.co.uk")


class ReturnPathQuotaTests(unittest.TestCase):
    def test_a_new_return_path_account_carries_the_quota_on_both_domains(self):
        for domain, domain_id in ((RETURN_PATH_COLLECTOR, "try-id"), (RETURN_PATH_SITES, "sites-id")):
            with self.subTest(domain=domain), \
                 mock.patch.object(pm, "_get_existing_account_names", return_value={}), \
                 mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
                 mock.patch.object(pm, "_record_mailbox_secret"), \
                 mock.patch.object(pm, "_create_account", return_value="new-id") as create:
                pm._reconcile_accounts(("admin", "s"), domain_id, (pm.RETURN_PATH_MAILBOX,), domain)
            args = create.call_args.args[2]
            self.assertEqual(args["quotas"], RETURN_PATH_QUOTAS)
            self.assertEqual(args["domainId"], domain_id)

    def test_an_ordinary_mailbox_gets_no_quota(self):
        with mock.patch.object(pm, "_get_existing_account_names", return_value={}), \
             mock.patch.object(pm, "_load_recorded_secrets", return_value={}), \
             mock.patch.object(pm, "_record_mailbox_secret"), \
             mock.patch.object(pm, "_create_account", return_value="new-id") as create, \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            pm._reconcile_accounts(("admin", "s"), "main-id", ("contact",))
        self.assertNotIn("quotas", create.call_args.args[2])


class ParseRunTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch("sys.stderr", new_callable=io.StringIO)
        self.stderr = patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_flags_parse_and_the_default_run_is_unchanged(self):
        run = pm.parse_run([])
        self.assertEqual((run.target, run.return_path_only, run.read_only), (None, False, False))
        run = pm.parse_run(["--domain", BLOG, "--only", "hello"])
        self.assertEqual((run.target, run.return_path_only, run.read_only), ((BLOG, "hello"), False, False))
        run = pm.parse_run(["--return-path-only", "--read-only"])
        self.assertEqual((run.target, run.return_path_only, run.read_only), (None, True, True))

    def test_return_path_only_with_a_pair_or_one_flag_is_refused_exit_2(self):
        for argv in (
            ["--return-path-only", "--domain", BLOG, "--only", "hello"],
            ["--return-path-only", "--only", "hello"],
            ["--return-path-only", "--domain", BLOG],
            ["--read-only"],
        ):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as caught:
                    pm.parse_run(argv)
                self.assertEqual(caught.exception.code, 2)

    def test_the_targeted_parser_refuses_the_return_path_flags(self):
        with self.assertRaises(SystemExit) as caught:
            pm.parse_args(["--return-path-only"])
        self.assertEqual(caught.exception.code, 2)


class RunDispatchTests(unittest.TestCase):
    def test_return_path_only_runs_only_the_return_path(self):
        with mock.patch.object(pm, "main_return_path", return_value=0) as rp, \
             mock.patch.object(pm, "main") as whole:
            self.assertEqual(pm.run_options(pm.Run(None, True, True)), 0)
        rp.assert_called_once_with(True)
        whole.assert_not_called()

    def test_the_default_run_still_runs_the_whole_step(self):
        with mock.patch.object(pm, "main_return_path") as rp, \
             mock.patch.object(pm, "main", return_value=0) as whole:
            pm.run_options(pm.Run((BLOG, "hello"), False, False))
        whole.assert_called_once_with((BLOG, "hello"))
        rp.assert_not_called()


class ReturnPathOutputTests(unittest.TestCase):
    def test_the_answer_is_one_json_object_of_address_to_status_with_no_secret(self):
        import json

        out = io.StringIO()
        with mock.patch.object(pm, "_load_admin_credentials", return_value=("admin", "s")), \
             mock.patch.object(pm, "_return_path_statuses", return_value={
                 RETURN_PATH_ADDRESSES[0]: "present", RETURN_PATH_ADDRESSES[1]: "domain-absent"}), \
             mock.patch("sys.stdout", out):
            self.assertEqual(pm.main_return_path(False), 0)
        self.assertEqual(json.loads(out.getvalue()), {
            RETURN_PATH_ADDRESSES[0]: "present", RETURN_PATH_ADDRESSES[1]: "domain-absent"})
        self.assertEqual(len(out.getvalue().strip().splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
