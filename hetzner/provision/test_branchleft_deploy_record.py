"""The first-deploy gate on the attestation record: with the offline switch on, a digest with no
passing record is refused by name. Each refusal has its own case; the switch off passes through."""

import hashlib
import json
import os
import tempfile
import unittest
from unittest import mock

import branchleft_deploy as bd

DIGEST = hashlib.sha256(b"a manifest the record is about").hexdigest()
IMAGE = f"ghcr.io/branchleft/ghost-tenant@sha256:{DIGEST}"


PORTAL = "ghcr.io/branchleft/portal-apps@sha256:" + DIGEST


class RecordGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.config = os.path.join(self.directory.name, "etc")
        self.records = os.path.join(self.config, "tenant-attestation")
        os.makedirs(self.records)
        open(os.path.join(self.records, "enabled"), "w", encoding="ascii").close()

    def write_record(self, body: object, digest: str = DIGEST) -> None:
        with open(
            os.path.join(self.records, f"{digest}.json"), "w", encoding="utf-8"
        ) as handle:
            handle.write(body if isinstance(body, str) else json.dumps(body))

    def refused(self) -> str:
        with self.assertRaises(bd.DeployError) as caught:
            bd.require_passing_record(IMAGE, config_dir=self.config)
        return str(caught.exception)

    def test_switch_off_passes_with_no_record(self) -> None:
        os.unlink(os.path.join(self.records, "enabled"))
        bd.require_passing_record(IMAGE, config_dir=self.config)

    def test_a_missing_record_is_refused_by_name(self) -> None:
        self.assertIn("no-record", self.refused())

    def test_a_failed_record_is_refused_by_name(self) -> None:
        self.write_record(
            {"digest": f"sha256:{DIGEST}", "verdict": "fail", "reason": "x"}
        )
        self.assertIn("record-failed", self.refused())

    def test_an_unreadable_record_is_refused_by_name(self) -> None:
        self.write_record("{not json")
        self.assertIn("record-unreadable", self.refused())

    def test_a_record_for_another_digest_is_refused_by_name(self) -> None:
        other = "e" * 64
        self.write_record(
            {"digest": f"sha256:{other}", "verdict": "pass", "reason": "x"}
        )
        self.assertIn("record-other-digest", self.refused())

    def test_a_passing_record_for_this_digest_passes(self) -> None:
        self.write_record(
            {"digest": f"sha256:{DIGEST}", "verdict": "pass", "reason": "x"}
        )
        bd.require_passing_record(IMAGE, config_dir=self.config)

    def test_an_image_other_than_the_customer_site_is_not_gated(self) -> None:
        # prefetch writes records only for ghost-tenant; every other registered image passes through.
        self.assertIsNone(bd.require_passing_record(PORTAL, config_dir=self.config))

    def deploy_refused_or_not(self, image: str) -> str:
        stack_dir = os.path.join(self.directory.name, "opt")
        os.makedirs(stack_dir)
        with mock.patch.object(bd, "verify_attestation", return_value=True):
            try:
                bd.deploy("site", image, config_dir=self.config, stack_dir=stack_dir, run=None)
            except bd.DeployError as error:
                return str(error)
        return "passed the gate"

    def test_deploy_refuses_a_customer_site_with_no_record_before_anything_else(self) -> None:
        self.assertIn("no-record", self.deploy_refused_or_not(IMAGE))

    def test_deploy_lets_a_customer_site_with_a_passing_record_on_to_the_compose_check(self) -> None:
        self.write_record({"digest": f"sha256:{DIGEST}", "verdict": "pass", "reason": "x"})
        self.assertIn("no compose file", self.deploy_refused_or_not(IMAGE))

    def test_deploy_does_not_gate_a_portal_image_with_no_record(self) -> None:
        self.assertIn("no compose file", self.deploy_refused_or_not(PORTAL))

    def test_a_tagged_customer_site_reference_is_refused_not_skipped(self) -> None:
        tagged = f"ghcr.io/branchleft/ghost-tenant:latest@sha256:{DIGEST}"
        with self.assertRaises(bd.DeployError) as caught:
            bd.require_passing_record(tagged, config_dir=self.config)
        self.assertIn("reference-not-canonical", str(caught.exception))

    def test_a_customer_site_reference_with_a_registry_port_is_refused_not_skipped(self) -> None:
        ported = f"ghcr.io:443/branchleft/ghost-tenant@sha256:{DIGEST}"
        with self.assertRaises(bd.DeployError) as caught:
            bd.require_passing_record(ported, config_dir=self.config)
        self.assertIn("reference-not-canonical", str(caught.exception))

    def test_a_tag_only_customer_site_reference_is_refused(self) -> None:
        with self.assertRaises(bd.DeployError) as caught:
            bd.require_passing_record(
                "ghcr.io/branchleft/ghost-tenant:latest", config_dir=self.config
            )
        self.assertIn("reference-not-canonical", str(caught.exception))

    def test_deploy_refuses_a_tagged_customer_site_reference_through_deploy(self) -> None:
        self.assertIn(
            "reference-not-canonical",
            self.deploy_refused_or_not(f"ghcr.io/branchleft/ghost-tenant:latest@sha256:{DIGEST}"),
        )
