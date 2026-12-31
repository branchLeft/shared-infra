"""Tests for the shared media bucket probe: a fake runner stands in for the live endpoint."""

from __future__ import annotations

import pathlib
import re
import unittest
from collections.abc import Sequence

import probe_shared_media_buckets as probe
from probe_shared_media_buckets import Outcome

OK = Outcome(ok=True, error_code="")
DENIED = Outcome(ok=False, error_code="AccessDenied")

# What the role-limited policy does: which (role, operation) pairs succeed.
CORRECT_POLICY: dict[tuple[str | None, str], Outcome] = {
    (None, "list-objects-v2"): DENIED,
    ("gateway", "put-object"): OK,
    ("gateway", "delete-object"): DENIED,
    ("reader", "get-object"): OK,
    ("reader", "list-objects-v2"): OK,
    ("reader", "put-object"): DENIED,
    ("erasure", "delete-object"): OK,
}


def fake_runner(policy: dict[tuple[str | None, str], Outcome]) -> probe.Runner:
    def run(role: str | None, args: Sequence[str]) -> Outcome:
        return policy.get((role, args[0]), Outcome(ok=False, error_code="UNKNOWN"))

    return run


def failures_of(policy: dict[tuple[str | None, str], Outcome]) -> list[str]:
    results = probe.run_checks("branchleft-shared-media-1", "run1", fake_runner(policy), "/tmp/b", "/tmp/o")
    return [r.check.name for r in results if r.failure]


class ProbePolicyTests(unittest.TestCase):
    def test_correct_policy_passes_every_check(self) -> None:
        self.assertEqual(failures_of(CORRECT_POLICY), [])

    def test_gateway_able_to_delete_is_red(self) -> None:
        # Sabotage: the gateway's delete succeeds. The probe must go red.
        policy = dict(CORRECT_POLICY)
        policy[("gateway", "delete-object")] = OK
        self.assertEqual(failures_of(policy), ["gateway delete refused"])

    def test_anonymous_list_allowed_is_red(self) -> None:
        policy = dict(CORRECT_POLICY)
        policy[(None, "list-objects-v2")] = OK
        self.assertEqual(failures_of(policy), ["anonymous list refused"])

    def test_reader_able_to_write_is_red(self) -> None:
        policy = dict(CORRECT_POLICY)
        policy[("reader", "put-object")] = OK
        self.assertEqual(failures_of(policy), ["reader write refused"])

    def test_erasure_unable_to_delete_is_red(self) -> None:
        policy = dict(CORRECT_POLICY)
        policy[("erasure", "delete-object")] = DENIED
        self.assertEqual(failures_of(policy), ["erasure deletes probe object"])

    def test_network_failure_is_not_a_refusal(self) -> None:
        # A call that fails for any reason but AccessDenied must not pass an expected refusal.
        policy = dict(CORRECT_POLICY)
        policy[("gateway", "delete-object")] = Outcome(ok=False, error_code="UNKNOWN")
        self.assertEqual(failures_of(policy), ["gateway delete refused"])

    def test_judge_expected_refusal_accepts_only_access_denied(self) -> None:
        check = probe.Check("x", None, False, ("list-objects-v2",))
        self.assertEqual(probe.judge(check, DENIED), "")
        self.assertNotEqual(probe.judge(check, Outcome(ok=False, error_code="NoSuchBucket")), "")

    def test_probe_writes_stay_under_the_probe_prefix(self) -> None:
        seen: list[str] = []

        def recording(role: str | None, args: Sequence[str]) -> Outcome:
            seen.extend(args[i + 1] for i, a in enumerate(args[:-1]) if a == "--key")
            return OK

        probe.run_checks("b", "run9", recording, "/tmp/b", "/tmp/o")
        self.assertTrue(seen)
        for key in seen:
            self.assertTrue(key.startswith("ci-probe/run9/"), key)


class CredentialTests(unittest.TestCase):
    def test_load_creds_takes_id_after_colon_and_secret_by_name(self) -> None:
        env = {
            "MEDIA_GATEWAY_KEY": "project-a:GW123",
            "MEDIA_GATEWAY_SECRET_ACCESS_KEY": "s1",
            "MEDIA_READER_KEY": "project-b:RD456",
            "MEDIA_READER_SECRET_ACCESS_KEY": "s2",
            "MEDIA_ERASURE_KEY": "project-c:ER789",
            "MEDIA_ERASURE_SECRET_ACCESS_KEY": "s3",
        }
        creds = probe.load_creds(env)
        self.assertEqual(creds["gateway"], probe.Creds("GW123", "s1"))

    def test_missing_secret_is_named_without_its_value(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            probe.load_creds({"MEDIA_GATEWAY_KEY": "p:GW"})
        self.assertIn("MEDIA_GATEWAY_SECRET_ACCESS_KEY", str(ctx.exception))


class WorkflowContractTests(unittest.TestCase):
    def test_location_matches_the_media_program(self) -> None:
        root = pathlib.Path(__file__).resolve().parent.parent
        program = (root / "hetzner" / "mediaBuckets.ts").read_text(encoding="utf-8")
        ci = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        location = re.search(r"MEDIA_LOCATION = '([a-z0-9]+)'", program)
        self.assertIsNotNone(location)
        assert location is not None
        self.assertIn(f"--endpoint https://{location.group(1)}.your-objectstorage.com", ci)


if __name__ == "__main__":
    unittest.main()
