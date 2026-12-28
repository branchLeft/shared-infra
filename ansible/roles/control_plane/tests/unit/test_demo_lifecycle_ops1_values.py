"""The values ops1 is really given hold everything the demo lifecycle worker needs.

The role keeps the worker off, without failing, while any input is missing. So a release that sets
one input and not another is green and starts nothing. This reads ops1's own owner values and holds
them together: once the image digest is set, the worker's readiness rule in vars/main.yml is true of
them. Taking the digest out again is the way to stop the worker, and passes.

The owner's address is not in the file (it is sealed), so a stand-in is used for it.
"""

import unittest
from collections.abc import Mapping

from sink_support import ROLE, _environment, _mapping, _text, _truth, _written, _yaml

OPS1 = ROLE.parents[1] / "owner_vars" / "ops1.yml"
BROKER_ENV = ROLE.parent / "broker_deploy" / "templates" / "broker.env.j2"
DEMO_DOMAIN_LINE = "BROKER_DEMO_MAIL_DOMAIN="


def _demo_mail_domain() -> str:
    """Return the domain the demo host's broker sends demo mail from."""
    lines = [line for line in _text(BROKER_ENV).splitlines() if line.startswith(DEMO_DOMAIN_LINE)]
    (line,) = lines
    return line.removeprefix(DEMO_DOMAIN_LINE)


def _expression(name: str) -> str:
    """Return the expression one variable of vars/main.yml is written as, without its braces."""
    return str(_written(name)).strip().removeprefix("{{").removesuffix("}}")


def _findings(values: Mapping[str, object]) -> list[str]:
    """Return why the worker would stay off, or lose demo mail, with these values."""
    if not values.get("demo_lifecycle_image_digest"):
        return []
    environment = _environment()
    context = dict(values)
    context["control_plane_lifecycle_owner_email"] = "owner@example.invalid"
    hosts = environment.compile_expression(_expression("control_plane_lifecycle_demo_hosts"))
    context["control_plane_lifecycle_demo_hosts"] = hosts(**context)
    findings: list[str] = []
    if not _truth(environment, _expression("control_plane_lifecycle_inputs_set"), context):
        findings.append("the digest is set and the worker's inputs are not all set")
    if values.get("mail_collector_demo_mail_domain") != _demo_mail_domain():
        findings.append("the collector's demo mail domain is not the demo host's")
    return findings


def _shipped() -> dict[str, object]:
    return dict(_mapping(_yaml(_text(OPS1))))


class Ops1WorkerValuesTests(unittest.TestCase):
    def test_the_shipped_values_are_enough(self) -> None:
        self.assertEqual(_findings(_shipped()), [])

    def test_sabotage_no_demo_host_is_listed(self) -> None:
        values = _shipped()
        values["demo_lifecycle_image_digest"] = "sha256:" + "a" * 64
        del values["mail_collector_hosts"]
        self.assertIn(
            "the digest is set and the worker's inputs are not all set", _findings(values)
        )

    def test_sabotage_the_demo_mail_domain_is_missing(self) -> None:
        values = _shipped()
        values["demo_lifecycle_image_digest"] = "sha256:" + "a" * 64
        del values["mail_collector_demo_mail_domain"]
        self.assertEqual(
            _findings(values), ["the collector's demo mail domain is not the demo host's"]
        )

    def test_the_digest_taken_out_stops_the_worker_and_passes(self) -> None:
        values = _shipped()
        values["demo_lifecycle_image_digest"] = ""
        self.assertEqual(_findings(values), [])


if __name__ == "__main__":
    unittest.main()
