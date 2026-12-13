# ruff: noqa: TRY003, DOC501
"""Tests that units.json lists what the newer release left running, against the prepared state.

The file names each unit the newer release made new or put in another state, compared with the
container before the first apply, plus the compose projects and containers that changed in the same
way, the roles skipped and the two commits. A unit that cannot be read refuses the file. Nothing
here starts a container: the engine is a model.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
from test_host_roundtrip_canary import ModelEngine, run_model, states

RUNNING = "enabled-state=enabled load=loaded active=active/running"
PREPARED_UNITS = {
    "unit:old.service": "enabled-state=enabled load=loaded active=active/running",
    "unit:same.service": RUNNING,
}
NEWER_UNITS = {
    "unit:old.service": "enabled-state=disabled load=loaded active=inactive/dead",
    "unit:same.service": RUNNING,
    "unit:new.service": RUNNING,
    # A timer the probe read while it was stopped for the capture; the record says it was active.
    "unit:bak.timer": "enabled-state=static load=loaded active=inactive/dead",
    "quiesce:timer:bak.timer": "was active/waiting",
    "compose:stack": "services=app,db containers=2 volumes=1 networks=1",
    "container:stack-app-1": (
        "image=x image-id=y state=running health=none restart=always project=stack service=app "
        "config=c1"
    ),
    "container:plain": (
        "image=x image-id=y state=exited health=none restart=no project=none service=none config=c2"
    ),
}


def a_run(prepared: dict[str, str], newer: dict[str, str]) -> rt.Result:
    base = states(docker=True)[0]
    engine = ModelEngine([{**base, **prepared}, {**base, **newer}, base, base])
    engine.prepared_state = {**base, **prepared}
    return run_model(engine)


def written(result: rt.Result) -> tuple[Path, Path]:
    directory = Path(tempfile.mkdtemp())
    rt.write_result(result, directory)
    return directory, directory / "units.json"


class UnitsTest(unittest.TestCase):
    def test_lists_only_what_the_newer_release_made_new_or_changed(self) -> None:
        result = a_run(PREPARED_UNITS, NEWER_UNITS)
        self.assertEqual(result.unit_refusal, "")
        _, path = written(result)
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            document["units"],
            [
                {"unit": "bak.timer", "enabled": "static", "load": "loaded", "active": "active"},
                {"unit": "new.service", "enabled": "enabled", "load": "loaded", "active": "active"},
                {
                    "unit": "old.service",
                    "enabled": "disabled",
                    "load": "loaded",
                    "active": "inactive",
                },
            ],
        )

    def test_a_unit_present_before_the_first_apply_and_unchanged_is_not_listed(self) -> None:
        result = a_run(PREPARED_UNITS, NEWER_UNITS)
        _, path = written(result)
        names = [u["unit"] for u in json.loads(path.read_text(encoding="utf-8"))["units"]]
        self.assertNotIn("same.service", names)

    def test_compose_projects_and_their_containers_are_listed_with_state(self) -> None:
        result = a_run(PREPARED_UNITS, NEWER_UNITS)
        _, path = written(result)
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            document["compose_projects"], [{"project": "stack", "services": ["app", "db"]}]
        )
        self.assertEqual(
            document["compose_containers"],
            [
                {
                    "container": "stack-app-1",
                    "project": "stack",
                    "service": "app",
                    "state": "running",
                    "health": "none",
                }
            ],
        )

    def test_roles_skipped_and_both_commits_are_in_the_file(self) -> None:
        result = a_run(PREPARED_UNITS, NEWER_UNITS)
        _, path = written(result)
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["roles_skipped"], {"beta": "needs a kernel"})
        self.assertEqual(document["older"], result.older)
        self.assertEqual(document["newer"], result.newer)
        self.assertEqual(document["host"], result.host)

    def test_the_file_is_stable_with_no_time_or_address_in_it(self) -> None:
        result = a_run(PREPARED_UNITS, NEWER_UNITS)
        directory, path = written(result)
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("seconds", text)
        self.assertIsNone(re.search(r"\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}", text))
        rt.write_result(result, directory)
        self.assertEqual(path.read_text(encoding="utf-8"), text)

    def test_a_unit_that_cannot_be_read_refuses_the_file(self) -> None:
        bad = {**NEWER_UNITS, "unit:bad.service": "load=loaded active=active/running"}
        result = a_run(PREPARED_UNITS, bad)
        self.assertTrue(result.unit_refusal)
        self.assertNotIn("bad.service", result.unit_refusal)
        _, path = written(result)
        self.assertFalse(path.exists())

    def test_a_refusal_prints_a_fixed_reason_and_no_unit_name(self) -> None:
        bad = {**NEWER_UNITS, "unit:bad.service": "load=loaded active=active/running"}
        result = a_run(PREPARED_UNITS, bad)
        stderr = io.StringIO()
        directory = Path(tempfile.mkdtemp())
        with contextlib.redirect_stderr(stderr):
            rt.write_result(result, directory)
        self.assertTrue(stderr.getvalue().startswith("units.json refused: "))
        self.assertNotIn("bad", stderr.getvalue())

    def test_a_container_before_the_first_apply_that_cannot_be_read_refuses_the_file(self) -> None:
        base = states(docker=True)[0]
        engine = ModelEngine([base, {**base, **NEWER_UNITS}, base, base])

        def unreadable(name: str, policy: Mapping[str, object]) -> rt.State:
            raise rt.RoundTripError("docker exec failed for tenantx.service")

        with mock.patch.object(engine, "read_prepared", unreadable):
            result = run_model(engine)
        self.assertTrue(result.unit_refusal)
        self.assertNotIn("tenantx", result.unit_refusal)
        _, path = written(result)
        self.assertFalse(path.exists())

    def test_the_verdict_is_the_same_whether_or_not_the_units_are_refused(self) -> None:
        clean = a_run(PREPARED_UNITS, NEWER_UNITS)
        refused = a_run(PREPARED_UNITS, {**NEWER_UNITS, "unit:bad": "load=x"})
        self.assertEqual(clean.verdict, refused.verdict)
        self.assertEqual(clean.exit_code, refused.exit_code)


if __name__ == "__main__":
    unittest.main()
