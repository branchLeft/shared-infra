"""Unit tests for the egress policy metric writer, and for the links that hold it to the role.

The program reads the live tables through an injected reader, so these run on any machine with no
firewall. Each verdict case below is one shape of the table; the sabotage cases cut the policy one
way at a time and each must read 0.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import demo_egress_metric as metric
import yaml

ROLE = Path(__file__).resolve().parents[2]
REPO = ROLE.parents[2]
VARS = ROLE / "vars" / "main.yml"
PUBLIC_EXPORTER_INSTALL = ROLE.parent / "node_exporter_public" / "tasks" / "_install.yml"
METRIC_TASKS = ROLE / "tasks" / "_metric.yml"
# The directory the Debian package's exporter reads when its ARGS name no textfile directory: the
# package's own default. demo1 runs node_exporter_public, not node_exporter.
DEBIAN_TEXTFILE_DIR = "/var/lib/prometheus/node-exporter"
UNIT = ROLE / "files" / "branchleft-demo-egress-metric.service"
TIMER = ROLE / "files" / "branchleft-demo-egress-metric.timer"

# One family's table as `iptables -S` prints it: the declaration, the jump first, the chain's rules.
IN_FORCE = [
    "-P INPUT ACCEPT",
    "-N DOCKER-USER",
    "-N BRANCHLEFT-DEMO-EGRESS",
    "-A DOCKER-USER -j BRANCHLEFT-DEMO-EGRESS",
    "-A DOCKER-USER -j RETURN",
    "-A BRANCHLEFT-DEMO-EGRESS -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN",
    "-A BRANCHLEFT-DEMO-EGRESS -i docker0 ! -o docker0 -j REJECT",
    "-A BRANCHLEFT-DEMO-EGRESS -i br-+ ! -o br-+ -j REJECT",
]


def without(lines: list[str], line: str) -> list[str]:
    """The table with one line taken out."""
    return [each for each in lines if each != line]


class VerdictTests(unittest.TestCase):
    def test_the_policy_as_the_egress_program_builds_it_is_in_force(self) -> None:
        self.assertTrue(metric.in_force(IN_FORCE))

    def test_a_missing_jump_from_docker_user_is_not_in_force(self) -> None:
        self.assertFalse(
            metric.in_force(without(IN_FORCE, "-A DOCKER-USER -j BRANCHLEFT-DEMO-EGRESS"))
        )

    def test_a_jump_that_is_not_first_is_not_in_force(self) -> None:
        lines = without(IN_FORCE, "-A DOCKER-USER -j BRANCHLEFT-DEMO-EGRESS")
        lines.insert(
            lines.index("-A DOCKER-USER -j RETURN") + 1, "-A DOCKER-USER -j BRANCHLEFT-DEMO-EGRESS"
        )
        self.assertFalse(metric.in_force(lines))

    def test_a_chain_that_does_not_end_in_a_reject_is_not_in_force(self) -> None:
        lines = without(IN_FORCE, "-A BRANCHLEFT-DEMO-EGRESS -i br-+ ! -o br-+ -j REJECT")
        lines.append("-A BRANCHLEFT-DEMO-EGRESS -j RETURN")
        self.assertFalse(metric.in_force(lines))

    def test_a_chain_that_is_not_declared_is_not_in_force(self) -> None:
        self.assertFalse(metric.in_force(without(IN_FORCE, "-N BRANCHLEFT-DEMO-EGRESS")))

    def test_a_table_with_no_policy_is_not_in_force(self) -> None:
        self.assertFalse(
            metric.in_force(["-P INPUT ACCEPT", "-N DOCKER-USER", "-A DOCKER-USER -j RETURN"])
        )


class ReadFailureTests(unittest.TestCase):
    def test_a_family_that_cannot_be_read_reads_zero_not_absent(self) -> None:
        def read(tool: str) -> list[str] | None:
            return None if tool == "ip6tables" else IN_FORCE

        self.assertEqual(metric.verdicts(read), {"ipv4": 1, "ipv6": 0})

    def test_each_family_is_read_with_its_own_tool(self) -> None:
        asked: list[str] = []

        def read(tool: str) -> list[str] | None:
            asked.append(tool)
            return IN_FORCE

        metric.verdicts(read)
        self.assertEqual(asked, ["iptables", "ip6tables"])


class WriteTests(unittest.TestCase):
    def test_the_file_names_each_family_and_is_replaced_whole(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "branchleft_demo_egress.prom"
            status = metric.main(
                read=lambda tool: IN_FORCE if tool == "iptables" else None, out=out
            )
            self.assertEqual(status, metric.OK)
            body = out.read_text(encoding="utf-8")
            self.assertIn('branchleft_demo_egress_policy_ok{family="ipv4"} 1', body)
            self.assertIn('branchleft_demo_egress_policy_ok{family="ipv6"} 0', body)
            self.assertEqual(out.stat().st_mode & 0o777, 0o644)
            self.assertEqual(sorted(p.name for p in Path(directory).iterdir()), [out.name])

    def test_a_write_that_cannot_be_made_fails_and_names_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "missing" / "branchleft_demo_egress.prom"
            self.assertEqual(metric.main(read=lambda tool: IN_FORCE, out=out), metric.FAILED)


class LinkTests(unittest.TestCase):
    def test_the_program_writes_to_the_directory_the_public_exporter_reads(self) -> None:
        role_dir = re.search(
            r"^demo1_egress_spool_textfile_dir:\s*(\S+)\s*$", VARS.read_text(encoding="utf-8"), re.M
        )
        assert role_dir is not None  # noqa: S101 - narrows the type
        # The exporter demo1 runs sets no textfile flag, so the package default is the directory it
        # reads.
        install = PUBLIC_EXPORTER_INSTALL.read_text(encoding="utf-8")
        arguments = re.findall(r'ARGS="([^"]*)"', install)
        self.assertEqual(len(arguments), 1)
        self.assertNotIn("textfile", arguments[0])
        self.assertEqual(role_dir.group(1), DEBIAN_TEXTFILE_DIR)
        self.assertEqual(str(metric.OUT.parent), DEBIAN_TEXTFILE_DIR)

    def test_the_metric_directory_is_made_before_the_program_is_installed(self) -> None:
        tasks = yaml.safe_load(METRIC_TASKS.read_text(encoding="utf-8"))
        made = [
            index
            for index, task in enumerate(tasks)
            if isinstance(task.get("ansible.builtin.file"), dict)
            and task["ansible.builtin.file"].get("path") == "{{ demo1_egress_spool_textfile_dir }}"
            and task["ansible.builtin.file"].get("state") == "directory"
        ]
        installed = [index for index, task in enumerate(tasks) if "ansible.builtin.copy" in task]
        self.assertEqual(len(made), 1)
        self.assertLess(made[0], installed[0])

    def test_the_unit_runs_the_installed_program(self) -> None:
        unit = UNIT.read_text(encoding="utf-8")
        self.assertIn("ExecStart=/usr/local/sbin/branchleft-demo-egress-metric\n", unit)

    def test_the_timer_is_named_for_the_unit_it_starts(self) -> None:
        self.assertEqual(UNIT.name.replace(".service", ".timer"), TIMER.name)
        self.assertIn("OnUnitInactiveSec=5min", TIMER.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
