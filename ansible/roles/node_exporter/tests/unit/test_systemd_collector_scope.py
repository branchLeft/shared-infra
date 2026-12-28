"""Unit tests for the node_exporter unit's systemd collector: what it reads, and nothing wider.

The alerts ComposeUnitRestartLoop and ComposeUnitFailed (hetzner/monitoring/render.ts) read
node_systemd_unit_state and node_systemd_service_restart_total for the compose template's
instances. Those series exist only when the exporter runs the systemd collector, with the
restart counter switched on. The collector is off by default and, once on, reports every unit
of the host, so it is limited to the compose instances: the host's other units are not the
estate's metrics to publish, and a wide include would put every unit in every scrape.

These tests read the unit file the role installs (a link to hetzner/provision/node-exporter.service)
and fail in seconds if the flags drift. Whether a real exporter then answers is the monitoring
runbook's read-back, not this file.
"""

import re
import unittest
from pathlib import Path

ROLE = Path(__file__).resolve().parents[2]
UNIT = ROLE / "files" / "node-exporter.service"

COLLECTOR = "--collector.systemd"
INCLUDE = "--collector.systemd.unit-include="
RESTARTS = "--collector.systemd.enable-restarts-metrics"


def exec_start_words() -> list[str]:
    """The words of the unit's one ExecStart= line.

    Raises:
        AssertionError: there is not exactly one ExecStart= line.
    """
    lines = [
        line.strip()
        for line in UNIT.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("ExecStart=")
    ]
    if len(lines) != 1:
        message = f"expected one ExecStart= line, found {len(lines)}"
        raise AssertionError(message)
    return lines[0].removeprefix("ExecStart=").split()


def include_pattern() -> str:
    """The unit-include regular expression, as systemd passes it to the exporter.

    Raises:
        AssertionError: there is not exactly one unit-include flag.
    """
    values = [word.removeprefix(INCLUDE) for word in exec_start_words() if word.startswith(INCLUDE)]
    if len(values) != 1:
        message = f"expected one {INCLUDE} flag, found {len(values)}"
        raise AssertionError(message)
    return values[0]


class SystemdCollectorScopeTests(unittest.TestCase):
    """The collector is on, counts restarts, and sees only the compose template's instances."""

    def test_the_systemd_collector_is_switched_on(self) -> None:
        self.assertIn(COLLECTOR, exec_start_words())

    def test_the_restart_counter_is_switched_on(self) -> None:
        self.assertIn(RESTARTS, exec_start_words())

    def test_the_include_matches_every_compose_instance(self) -> None:
        # node_exporter anchors the pattern: ^(?:pattern)$.
        pattern = re.compile(f"^(?:{include_pattern()})$")
        for name in (
            "branchleft-compose@edge.service",
            "branchleft-compose@control-plane.service",
            "branchleft-compose@Molecule-Probe.service",
            "branchleft-compose@db.service",
        ):
            with self.subTest(name=name):
                self.assertIsNotNone(pattern.match(name))

    def test_the_include_matches_the_provisioning_and_first_backup_units(self) -> None:
        # The provisioning controller's pass and its relay, and the tenant backup enrolment's run.
        pattern = re.compile(f"^(?:{include_pattern()})$")
        for name in (
            "provisioning-controller.service",
            "provisioning-controller-relay.service",
            "branchleft-enrol-tenant-backup.service",
        ):
            with self.subTest(name=name):
                self.assertIsNotNone(pattern.match(name))

    def test_the_include_matches_the_content_safety_unit(self) -> None:
        # The content-safety service's hash source, which SafetyHashSourceDown reads.
        pattern = re.compile(f"^(?:{include_pattern()})$")
        self.assertIsNotNone(pattern.match("content-safety.service"))

    def test_no_collector_flag_is_repeated(self) -> None:
        # node_exporter rejects a repeated single-value flag, so the unit would not start.
        # Two unit-include flags would also mean one of two intended patterns is silently dropped.
        words = exec_start_words()
        for flag in (COLLECTOR, INCLUDE.removesuffix("="), RESTARTS.split("=")[0]):
            with self.subTest(flag=flag):
                count = sum(1 for word in words if word == flag or word.startswith(f"{flag}="))
                self.assertLessEqual(count, 1, f"{flag} appears {count} times in ExecStart=")

    def test_the_include_matches_no_other_unit(self) -> None:
        pattern = re.compile(f"^(?:{include_pattern()})$")
        for name in (
            "branchleft-compose@.service",
            "branchleft-compose@edge.timer",
            "branchleft-compose@edge.service.d",
            "docker.service",
            "ssh.service",
            "node_exporter.service",
            "branchleft-deploy.service",
            "xbranchleft-compose@edge.service",
            "provisioning-controller.timer",
            "provisioning-controller.path",
            "provisioning-controller-extra.service",
            "provisioning-controller-relay.timer",
            "branchleft-enrol-tenant-backup.timer",
            "branchleft-enrol-tenant-backup.path",
            "xprovisioning-controller.service",
        ):
            with self.subTest(name=name):
                self.assertIsNone(pattern.match(name))

    def test_the_include_has_no_backslash_systemd_would_read_as_an_escape(self) -> None:
        # ExecStart= reads C-style escapes, so `\.` would reach the exporter changed or
        # dropped. A character class does the same work.
        self.assertNotIn("\\", include_pattern())

    def test_the_include_has_no_specifier_or_variable_systemd_would_expand(self) -> None:
        for character in ("%", "$"):
            with self.subTest(character=character):
                self.assertNotIn(character, include_pattern())

    def test_the_include_is_one_word(self) -> None:
        # A space would split the flag, and the exporter would take its tail as an argument.
        self.assertNotRegex(include_pattern(), r"\s")


if __name__ == "__main__":
    unittest.main()
