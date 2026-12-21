#!/usr/bin/env python3
"""Fixture tests for cancel-superseded-waiting: the keep-or-clear decision.

The job shapes are the ones the cancel step reads from the jobs listing of an
older push run of ci.yml. Each test names the rule it proves."""

import contextlib
import io
import pathlib
import sys
import unittest


from script_loader import load_script


superseded = load_script(
    pathlib.Path(__file__).resolve().parent / "cancel-superseded-waiting.py",
    "cancel_superseded_waiting",
)

MAIL = "Apply (mail, pulumi up)"
NETWORK = "Apply (hetzner network, pulumi up)"
ESTATE = "Apply (hetzner estate, pulumi up)"
DNS = "Apply (hetzner dns, pulumi up)"
TENANTS = "Apply (hetzner tenants, pulumi up)"
RELEASE_RECORDS = "Apply (hetzner release-records, pulumi up)"
PROMOTION_LEDGER = "Apply (hetzner promotion-ledger, pulumi up)"
PLAN_MAIL = "Plan (mail, pulumi preview)"


def job(name, status, conclusion=None):
    return {"name": name, "status": status, "conclusion": conclusion}


def planned(
    mail=False, network=False, estate=False, dns=False, tenants=False, release_records=False,
    media=False, promotion_ledger=False,
):
    return {
        "mail": mail,
        "hetzner_network": network,
        "hetzner_estate": estate,
        "hetzner_dns": dns,
        "hetzner_tenants": tenants,
        "hetzner_release_records": release_records,
        "hetzner_media": media,
        "hetzner_promotion_ledger": promotion_ledger,
    }


class RunThirtyEightMillionShape(unittest.TestCase):
    """Run 38425376153's job shape: one apply success, one cancelled, one
    waiting on a stack this push planned. The old rule kept it on the success."""

    JOBS = [
        job(PLAN_MAIL, "completed", "success"),
        job(MAIL, "completed", "cancelled"),
        job(NETWORK, "completed", "success"),
        job(ESTATE, "waiting"),
    ]

    def test_clears_a_waiting_apply_whose_sibling_applies_finished(self):
        verdict, reason = superseded.decide(
            self.JOBS, planned(mail=False, network=False, estate=True)
        )
        self.assertEqual(verdict, "cancel", reason)
        self.assertIn(ESTATE, reason)

    def test_clears_when_every_stack_was_planned(self):
        verdict, _ = superseded.decide(
            self.JOBS, planned(mail=True, network=True, estate=True)
        )
        self.assertEqual(verdict, "cancel")


class KeepRules(unittest.TestCase):
    def test_keeps_a_run_with_a_job_in_progress(self):
        jobs = [job(MAIL, "in_progress"), job(ESTATE, "waiting")]
        verdict, reason = superseded.decide(jobs, planned(estate=True))
        self.assertEqual(verdict, "keep")
        self.assertIn("in progress", reason)
        self.assertIn(MAIL, reason)

    def test_keeps_a_run_with_a_job_in_progress_that_is_not_an_apply(self):
        jobs = [job("Plan (hetzner estate, pulumi preview)", "in_progress"), job(ESTATE, "waiting")]
        verdict, _ = superseded.decide(jobs, planned(estate=True))
        self.assertEqual(verdict, "keep")

    def test_keeps_a_waiting_apply_on_a_stack_this_push_did_not_plan(self):
        jobs = [job(MAIL, "waiting"), job(NETWORK, "waiting")]
        verdict, reason = superseded.decide(jobs, planned(mail=True, network=False))
        self.assertEqual(verdict, "keep")
        self.assertIn(NETWORK, reason)
        self.assertIn("did not plan", reason)

    def test_keeps_a_run_with_no_apply_waiting(self):
        jobs = [job(MAIL, "completed", "skipped"), job(ESTATE, "queued")]
        verdict, reason = superseded.decide(jobs, planned(mail=True, estate=True))
        self.assertEqual(verdict, "keep")
        self.assertIn("no apply is waiting", reason)

    def test_keeps_a_run_with_no_apply_job(self):
        verdict, reason = superseded.decide([job(PLAN_MAIL, "waiting")], planned(mail=True))
        self.assertEqual(verdict, "keep")
        self.assertIn("no apply job", reason)

    def test_keeps_a_waiting_dns_apply_when_this_push_did_not_plan_dns(self):
        jobs = [job(DNS, "waiting"), job(NETWORK, "waiting")]
        verdict, reason = superseded.decide(jobs, planned(network=True, dns=False))
        self.assertEqual(verdict, "keep")
        self.assertIn(DNS, reason)
        self.assertIn("did not plan", reason)

    def test_clears_a_waiting_dns_apply_when_this_push_planned_dns(self):
        verdict, reason = superseded.decide([job(DNS, "waiting")], planned(dns=True))
        self.assertEqual(verdict, "cancel", reason)
        self.assertIn(DNS, reason)

    def test_clears_a_waiting_tenants_apply_when_this_push_planned_tenants(self):
        verdict, reason = superseded.decide([job(TENANTS, "waiting")], planned(tenants=True))
        self.assertEqual(verdict, "cancel", reason)
        self.assertIn(TENANTS, reason)

    def test_keeps_a_waiting_tenants_apply_when_this_push_did_not_plan_tenants(self):
        # The tenants apply is a stack of its own: a push that planned every
        # other stack must not cancel a run still waiting to apply tenants.
        verdict, reason = superseded.decide(
            [job(TENANTS, "waiting")], planned(mail=True, network=True, estate=True, dns=True)
        )
        self.assertEqual(verdict, "keep", reason)
        self.assertIn("did not plan its stack", reason)

    def test_clears_a_waiting_release_records_apply_only_when_this_push_planned_it(self):
        verdict, reason = superseded.decide(
            [job(RELEASE_RECORDS, "waiting")], planned(release_records=True)
        )
        self.assertEqual(verdict, "cancel", reason)
        self.assertIn(RELEASE_RECORDS, reason)
        verdict, reason = superseded.decide(
            [job(RELEASE_RECORDS, "waiting")],
            planned(mail=True, network=True, estate=True, dns=True, tenants=True),
        )
        self.assertEqual(verdict, "keep", reason)
        self.assertIn("did not plan its stack", reason)

    def test_clears_a_waiting_promotion_ledger_apply_only_when_this_push_planned_it(self):
        verdict, reason = superseded.decide(
            [job(PROMOTION_LEDGER, "waiting")], planned(promotion_ledger=True)
        )
        self.assertEqual(verdict, "cancel", reason)
        self.assertIn(PROMOTION_LEDGER, reason)
        verdict, reason = superseded.decide(
            [job(PROMOTION_LEDGER, "waiting")],
            planned(
                mail=True, network=True, estate=True, dns=True, tenants=True, release_records=True
            ),
        )
        self.assertEqual(verdict, "keep", reason)
        self.assertIn("did not plan its stack", reason)

    def test_keeps_an_unrecognised_apply_name(self):
        jobs = [job("Apply (somewhere else, pulumi up)", "waiting")]
        verdict, _ = superseded.decide(jobs, planned(mail=True, network=True, estate=True))
        self.assertEqual(verdict, "keep")


class ListingReading(unittest.TestCase):
    def run_main(self, text):
        argv = ["--mail", "true", "--network", "false", "--estate", "true", "--dns", "false", "--tenants", "false", "--release-records", "false", "--media", "false", "--promotion-ledger", "false"]
        out = io.StringIO()
        original = sys.stdin
        sys.stdin = io.StringIO(text)
        try:
            with contextlib.redirect_stdout(out):
                code = superseded.main(argv)
        finally:
            sys.stdin = original
        return code, out.getvalue()

    def test_prints_the_verdict_and_the_reason(self):
        listing = '{"jobs": [{"name": "%s", "status": "waiting"}]}' % ESTATE
        code, out = self.run_main(listing)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("cancel: "), out)

    def test_the_dns_flag_is_required(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                superseded.main(["--mail", "true", "--network", "false", "--estate", "true"])
        self.assertEqual(raised.exception.code, 2)

    def test_the_tenants_flag_is_required(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                superseded.main(
                    ["--mail", "true", "--network", "false", "--estate", "true", "--dns", "false"]
                )
        self.assertEqual(raised.exception.code, 2)

    def test_an_unreadable_listing_exits_nonzero_and_prints_nothing(self):
        code, out = self.run_main("not json")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")

    def test_a_listing_without_a_jobs_list_exits_nonzero(self):
        code, out = self.run_main('{"message": "Resource not accessible"}')
        self.assertEqual(code, 1)
        self.assertEqual(out, "")


if __name__ == "__main__":
    unittest.main()
