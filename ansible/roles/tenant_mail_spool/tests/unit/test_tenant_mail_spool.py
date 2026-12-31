"""The tenant_mail_spool role's text and its vendored golden, held without Ansible or Docker.

The container checks are the Molecule scenarios' (CI runs them). These read the role's own files,
so a change that drops a firewall check, loosens the input gate, writes the token as a value, moves
the switch's gate, or edits the golden by one byte is red here, and the test names it.
"""

from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from jinja2 import Environment

ROLE = Path(__file__).resolve().parents[2]
GOLDEN = ROLE / "files/ghost-platform/render-core/test/golden/mail-spool-compose.appt1.yml"
DROPIN = ROLE / "templates/10-boot-order-and-firewall.conf.j2"
APPLY = ROLE / "tasks/_apply.yml"
RETIRE = ROLE / "tasks/_retire.yml"
READBACK = ROLE / "tasks/_readback.yml"
MAIN = ROLE / "tasks/main.yml"
VARS = ROLE / "vars/main.yml"
MAIN_CONF = ROLE / "meta/argument_specs.yml"

INPUT_CHECKS = (
    "ExecStartPre=/usr/sbin/iptables -w -C INPUT "
    "-i br-mailspool -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "ExecStartPre=/usr/sbin/iptables -w -C INPUT -i br-mailspool -j DROP",
    "ExecStartPre=/usr/sbin/iptables -w -C INPUT "
    "-s 10.231.204.0/23 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "ExecStartPre=/usr/sbin/iptables -w -C INPUT -s 10.231.204.0/23 -j DROP",
)
DIAL_OUT_CHECK = (
    "ExecStartPre=/usr/sbin/iptables -w -C DOCKER-USER -i br-mailspool ! -o br-mailspool -j DROP"
)
SLOT_NAMES = frozenset(f"branchleft-mail-{n}" for n in range(30000, 30064))


class GoldenIsHeldToItsPin(unittest.TestCase):
    def test_golden_is_held_to_its_pin(self) -> None:
        pin = re.search(
            r"^tenant_mail_spool_compose_sha256: ([0-9a-f]{64})$",
            VARS.read_text(),
            re.M,
        )
        if pin is None:
            self.fail("the pin of the compose file is not in vars/main.yml")
        self.assertEqual(pin.group(1), hashlib.sha256(GOLDEN.read_bytes()).hexdigest())

    def test_golden_has_one_published_port_on_loopback(self) -> None:
        # Only the ports block of the service is compared; other lines may name 127.0.0.1.
        lines = GOLDEN.read_text().splitlines()
        start = lines.index("    ports:")
        block = [lines[start]]
        for line in lines[start + 1 :]:
            if not line.startswith("      - "):
                break
            block.append(line)
        self.assertEqual(["    ports:", "      - '127.0.0.1:8095:8081'"], block)

    def test_golden_networks_are_the_drain_network_and_sixty_four_slots(self) -> None:
        names = set(re.findall(r"^  (branchleft-mail-\d+):$", GOLDEN.read_text(), re.M))
        self.assertEqual(
            SLOT_NAMES,
            names,
            "the top-level slot networks are 30000 to 30063, no more, no fewer",
        )
        self.assertIn("  branchleft-mail-spool-drain:", GOLDEN.read_text())

    def test_golden_drain_token_is_only_the_hash_interpolation(self) -> None:
        text = GOLDEN.read_text()
        self.assertIn("SHIM_DRAIN_TOKEN_SHA256: '${SHIM_DRAIN_TOKEN_SHA256:?", text)
        self.assertIsNone(re.search(r"SHIM_DRAIN_TOKEN:", text))

    def test_golden_restarts_unless_stopped(self) -> None:
        self.assertIn("restart: 'unless-stopped'", GOLDEN.read_text())


class InputChecksInTheDropIn(unittest.TestCase):
    def test_drop_in_has_the_four_input_checks_as_exec_start_pre_lines_without_a_dash(
        self,
    ) -> None:
        lines = DROPIN.read_text().splitlines()
        for check in INPUT_CHECKS:
            with self.subTest(check=check):
                self.assertEqual(1, lines.count(check), "one check line per INPUT rule")
        for line in lines:
            if line.startswith("ExecStartPre="):
                self.assertNotIn("ExecStartPre=-", line, "a failed check must stop the start")

    def test_the_start_is_refused_without_the_rule_that_stops_the_spool_dialling_out(self) -> None:
        lines = DROPIN.read_text().splitlines()
        self.assertEqual(1, lines.count(DIAL_OUT_CHECK), "the DOCKER-USER drop is not checked")
        # Nothing else is run before the start, so this count is the README's and the comments'.
        self.assertEqual(5, sum(line.startswith("ExecStartPre=") for line in lines))

    def test_drop_in_orders_the_instance_after_the_policy_unit(self) -> None:
        text = DROPIN.read_text()
        self.assertIn("After=branchleft-docker-user-policy.service", text)
        self.assertIn("Wants=branchleft-docker-user-policy.service", text)
        self.assertIn("PartOf=branchleft-docker-user-policy.service", text)

    def test_the_policy_unit_is_not_required_so_its_failure_does_not_cancel_the_start(self) -> None:
        self.assertIsNone(
            re.search(r"^Requires=.*branchleft-docker-user-policy", DROPIN.read_text(), re.M)
        )

    def test_exec_stop_post_stops_the_container_and_there_is_no_exec_stop(self) -> None:
        lines = DROPIN.read_text().splitlines()
        self.assertIn("ExecStopPost=/usr/bin/docker compose stop", lines)
        self.assertFalse([line for line in lines if line.startswith("ExecStop=")])


class InputGates(unittest.TestCase):
    def test_the_hash_is_required_when_on_and_is_64_lower_case_hex(self) -> None:
        text = MAIN.read_text()
        self.assertIn(
            "tenant_mail_spool_drain_token_sha256 is match(tenant_mail_spool_hash_pattern)",
            text,
        )
        pattern = re.search(r"^tenant_mail_spool_hash_pattern: '(.+)'$", VARS.read_text(), re.M)
        if pattern is None:
            self.fail("the hash pattern is not in vars/main.yml")
        self.assertEqual(r"^[0-9a-f]{64}\Z", pattern.group(1))

    def test_the_token_file_holds_the_hash_line_and_never_a_token_line(self) -> None:
        text = APPLY.read_text()
        self.assertIn(
            'content: "SHIM_DRAIN_TOKEN_SHA256={{ tenant_mail_spool_drain_token_sha256 }}\\n"',
            text,
        )
        self.assertIsNone(re.search(r"SHIM_DRAIN_TOKEN=", text))

    def test_apply_runs_only_when_the_switch_is_on(self) -> None:
        self.assertIn(
            "include_tasks: _apply.yml\n  when: tenant_mail_spool_enabled | bool",
            MAIN.read_text(),
        )

    def test_the_switch_defaults_to_off(self) -> None:
        defaults = (ROLE / "defaults/main.yml").read_text()
        self.assertIn("tenant_mail_spool_enabled: false", defaults)
        self.assertIn("tenant_mail_spool_enabled", MAIN_CONF.read_text())


class SwitchedOff(unittest.TestCase):
    def test_off_with_the_drop_in_on_the_host_stops_and_disables_the_unit(self) -> None:
        retire = RETIRE.read_text()
        self.assertIn("state: stopped", retire)
        self.assertIn("enabled: false", retire)
        self.assertIn("when: tenant_mail_spool_retire_dropin.stat.exists", retire)
        self.assertIn(
            "include_tasks: _retire.yml\n  when: not (tenant_mail_spool_enabled | bool)",
            MAIN.read_text(),
        )

    def test_off_without_the_drop_in_changes_nothing(self) -> None:
        retire = RETIRE.read_text()
        # The retire writes no file: only a read of the drop-in, the systemd action, and the
        # container's own stop and read-back, each gated on the drop-in being there.
        for writer in ("ansible.builtin.copy", "ansible.builtin.file", "ansible.builtin.template"):
            with self.subTest(writer=writer):
                self.assertNotIn(writer, retire)
        self.assertGreaterEqual(retire.count("tenant_mail_spool_retire_dropin.stat.exists"), 4)


class FreshHostPlan(unittest.TestCase):
    def test_a_plan_on_a_fresh_host_skips_writes_into_directories_that_are_not_there(
        self,
    ) -> None:
        apply = APPLY.read_text()
        self.assertIn("when: tenant_mail_spool_project_stat.stat.exists", apply)
        self.assertIn("when: tenant_mail_spool_dropin_dir_stat.stat.exists", apply)
        self.assertIn("ANS-10", apply)

    def test_a_volume_path_that_is_not_docker_s_is_refused_by_name(self) -> None:
        apply = APPLY.read_text()
        self.assertRegex(
            apply,
            r"name: Refuse a queue volume whose data directory is not where Docker keeps volumes",
        )
        self.assertRegex(apply, r"will not give another path to the spool's account")


class MailRangeInputRules(unittest.TestCase):
    """The two mail-range INPUT rules the drop-in's checks read are written by this role.

    Before this change nothing wrote them: the policy program writes only the bridge rules, and the
    Molecule prepare loaded the range rules by hand, so a real host had no rule and the spool
    refused to start on every release.
    """

    INPUT_UNIT = ROLE / "templates/branchleft-mail-spool-input.service.j2"
    PREPARE = ROLE / "molecule/default/prepare.yml"

    def setUp(self) -> None:
        self.unit = self.INPUT_UNIT.read_text()
        self.lines = [line.strip() for line in self.unit.splitlines()]

    def test_the_unit_writes_both_range_rules_at_the_top_of_input(self) -> None:
        self.assertIn(
            "ExecStart=/usr/sbin/iptables -w -I INPUT 1 -s 10.231.204.0/23 -j DROP", self.lines
        )
        self.assertIn(
            "ExecStart=/usr/sbin/iptables -w -I INPUT 1 -s 10.231.204.0/23 "
            "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            self.lines,
        )

    def test_the_drop_is_inserted_before_the_accept_so_the_accept_sits_above_it(self) -> None:
        drop = self.lines.index(
            "ExecStart=/usr/sbin/iptables -w -I INPUT 1 -s 10.231.204.0/23 -j DROP"
        )
        accept = next(
            i
            for i, line in enumerate(self.lines)
            if line.startswith("ExecStart=") and line.endswith("-j ACCEPT") and "10.231.204.0/23" in line
        )
        self.assertLess(drop, accept)

    def test_each_start_removes_the_rules_first_so_a_restart_does_not_duplicate_them(self) -> None:
        self.assertIn(
            "ExecStartPre=-/usr/sbin/iptables -w -D INPUT -s 10.231.204.0/23 -j DROP", self.lines
        )
        self.assertIn(
            "ExecStartPre=-/usr/sbin/iptables -w -D INPUT -s 10.231.204.0/23 "
            "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            self.lines,
        )

    def test_the_unit_is_a_oneshot_that_stays_active_and_is_wanted_at_boot(self) -> None:
        self.assertIn("Type=oneshot", self.lines)
        self.assertIn("RemainAfterExit=yes", self.lines)
        self.assertIn("WantedBy=multi-user.target", self.lines)
        self.assertFalse(any(line.startswith("ExecStop=") for line in self.lines))

    def test_the_spool_drop_in_wants_and_orders_after_the_rules_unit(self) -> None:
        text = DROPIN.read_text()
        self.assertIn("Wants=branchleft-mail-spool-input.service", text)
        self.assertIn("After=branchleft-mail-spool-input.service", text)

    def test_the_role_starts_the_rules_unit_before_the_spool_is_started(self) -> None:
        apply_text = APPLY.read_text()
        rules_start = apply_text.index("name: '{{ tenant_mail_spool_input_unit }}'")
        spool_start = apply_text.index("Enable the spool's unit and start it")
        self.assertLess(rules_start, spool_start)
        self.assertIn("tenant_mail_spool_input_unit_dest", apply_text)

    def test_the_test_scaffolding_does_not_load_the_range_rules_itself(self) -> None:
        # A prepare that loads these rules hides a host where the role does not write them.
        self.assertNotIn("10.231.204.0/23", self.PREPARE.read_text())


if __name__ == "__main__":
    unittest.main()


STOP_TASK = "Stop the spool's container by its name, with the grace period the golden names"
START_TASK = (
    "Enable the spool's unit and start it, or restart it when its stamp is missing or differs"
)
HASH_CHECK_TASK = "Refuse a container whose drain token hash is not the one the host holds"


def _task(text: str, name: str) -> str:
    """The text of one task, from its name line to the next task."""
    start = text.index(f"- name: {name}")
    end = text.find("\n- name: ", start + 1)
    return text[start:] if end == -1 else text[start:end]


class RetireStopsTheContainer(unittest.TestCase):
    def test_the_container_is_stopped_by_its_name_whatever_the_unit_state(self) -> None:
        stop = _task(RETIRE.read_text(), STOP_TASK)
        self.assertEqual(
            yaml.safe_load(stop)[0]["ansible.builtin.command"]["argv"],
            [
                "{{ tenant_mail_spool_docker }}",
                "stop",
                "-t",
                "{{ tenant_mail_spool_stop_timeout }}",
                "{{ tenant_mail_spool_container }}",
            ],
        )
        self.assertNotIn("ActiveState", stop)
        self.assertNotIn("UnitFileState", stop)

    def test_the_stop_is_not_run_in_a_plan_and_a_plan_says_what_it_would_stop(self) -> None:
        text = RETIRE.read_text()
        self.assertIn("not ansible_check_mode", _task(text, STOP_TASK))
        self.assertIn("ansible_check_mode", _task(text, "Say what an apply would stop in a plan"))

    def test_the_container_is_read_back_after_the_stop_and_the_role_fails_by_name(self) -> None:
        text = RETIRE.read_text()
        self.assertLess(
            text.index("- name: Stop the spool's container by its name"),
            text.index("- name: Read back whether the spool's container runs after the stop"),
        )
        refuse = _task(text, "Refuse a spool whose container still runs after the switch is off")
        self.assertIn("tenant_mail_spool_retire_stopped", refuse)
        self.assertIn("{{ tenant_mail_spool_container }}", refuse)

    def test_the_switch_off_passes_only_on_docker_saying_stopped_or_absent(self) -> None:
        refuse = _task(
            RETIRE.read_text(), "Refuse a spool whose container still runs after the switch is off"
        )
        rule = yaml.safe_load(refuse)[0].get("vars", {}).get("tenant_mail_spool_retire_stopped")
        if rule is None:
            self.fail("the switch-off has no rule for what counts as stopped")
        judge = Environment(autoescape=True)
        judge.tests["search"] = lambda text, pattern: re.search(pattern, text) is not None
        stopped = judge.compile_expression(rule.strip().removeprefix("{{").removesuffix("}}"))
        down = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock."
        for name, answer, want in (
            ("stopped", {"rc": 0, "stdout": "false", "stderr": ""}, True),
            ("absent", {"rc": 1, "stdout": "", "stderr": "Error: No such object: x"}, True),
            (
                "absent, new spelling",
                {"rc": 1, "stdout": "", "stderr": "error: no such object: x"},
                True,
            ),
            ("still running", {"rc": 0, "stdout": "true", "stderr": ""}, False),
            ("Docker does not answer", {"rc": 1, "stdout": "", "stderr": down}, False),
            ("no answer at all", {"rc": 0, "stdout": "", "stderr": ""}, False),
            ("no docker program", {"rc": 2, "msg": "No such file or directory"}, False),
        ):
            with self.subTest(answer=name):
                self.assertIs(want, bool(stopped(tenant_mail_spool_retire_after=answer)))

    def test_a_missing_container_is_nothing_to_stop(self) -> None:
        running = _task(RETIRE.read_text(), "Read whether the spool's container runs")
        self.assertIn("failed_when: false", running)
        self.assertIn(
            "(tenant_mail_spool_retire_running.stdout | default('')) == 'true'", RETIRE.read_text()
        )


class StampDecidesTheRestart(unittest.TestCase):
    def test_the_start_is_a_restart_when_the_stamp_says_so_and_not_when_a_task_changed(
        self,
    ) -> None:
        text = APPLY.read_text()
        start = _task(text, START_TASK)
        self.assertIn("tenant_mail_spool_restart_needed", start)
        self.assertNotIn("changed", start)

    def test_the_restart_decision_reads_the_recorded_stamp_by_its_checksum(self) -> None:
        text = APPLY.read_text()
        decide = _task(text, "Work out whether the spool restarts or only starts")
        self.assertIn("tenant_mail_spool_recorded_stamp.stat.checksum", decide)
        self.assertIn("tenant_mail_spool_recorded_stamp.stat.exists", decide)
        self.assertIn("hash('sha256')", decide)

    def test_the_stamp_is_worked_out_from_the_wanted_content_with_no_log(self) -> None:
        text = APPLY.read_text()
        work = _task(text, "Work out the stamp of the content the spool depends on")
        for part in ("'compose'", "'image'", "'hash'", "'dropin'"):
            with self.subTest(part=part):
                self.assertIn(part, work)
        self.assertIn("no_log: true", work)

    def test_the_stamp_is_written_only_after_the_read_back(self) -> None:
        text = APPLY.read_text()
        self.assertLess(
            text.index("- name: Read the running spool back"),
            text.index("- name: Record the stamp, now that the read-back has passed"),
        )
        record = _task(text, "Record the stamp, now that the read-back has passed")
        self.assertIn("tenant_mail_spool_stamp_path", record)
        self.assertIn("mode: '0600'", record)
        self.assertIn("when: not ansible_check_mode", record)


class ReadBackComparesTheToken(unittest.TestCase):
    def test_the_container_drain_token_hash_is_compared_with_the_wanted_one_unshown(
        self,
    ) -> None:
        check = _task(READBACK.read_text(), HASH_CHECK_TASK)
        self.assertIn(
            "('SHIM_DRAIN_TOKEN_SHA256=' ~ tenant_mail_spool_drain_token_sha256) in", check
        )
        self.assertIn("Config.Env", check)
        # The hash is public and the failure names no value, so the assert needs no no_log.
        self.assertNotIn("no_log", check)
        self.assertNotIn("{{ tenant_mail_spool_drain_token_sha256 }}\n", check.split("fail_msg")[1])


# A task keyword is read by Ansible from the task itself. Written inside a module's argument
# mapping, it is an argument the module refuses: the task fails with "Unsupported parameters".
TASK_KEYWORDS = frozenset(
    {
        "no_log",
        "when",
        "register",
        "diff",
        "become",
        "check_mode",
        "changed_when",
        "failed_when",
        "loop",
        "notify",
    }
)
TASK_FILES = tuple(sorted((ROLE / "tasks").glob("*.yml"))) + (ROLE / "handlers/main.yml",)


def keyword_problems(document: object, label: str) -> list[str]:
    """Return each task keyword that sits inside a module's argument mapping of a task."""
    found: list[str] = []
    for task in _tasks(document):
        for module, arguments in task.items():
            if isinstance(arguments, dict):
                for keyword in sorted(TASK_KEYWORDS & set(arguments)):
                    found.append(f"{label}: {module} takes {keyword} inside its arguments")
    return found


def _tasks(node: object) -> list[dict[str, Any]]:
    """Return every task in a tasks or handlers document, blocks included."""
    tasks: list[dict[str, Any]] = []
    for task in node if isinstance(node, list) else []:
        if isinstance(task, dict):
            tasks.append(task)
            for key in ("block", "rescue", "always"):
                tasks.extend(_tasks(task.get(key)))
    return tasks


class TaskKeywordsStayOutOfModuleArguments(unittest.TestCase):
    def test_no_task_keyword_sits_inside_a_module_argument_mapping(self) -> None:
        found: list[str] = []
        for path in TASK_FILES:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            found.extend(keyword_problems(document, path.relative_to(ROLE).as_posix()))
        self.assertEqual(found, [])

    def test_the_check_finds_a_keyword_inside_module_arguments(self) -> None:
        document = yaml.safe_load(
            "- name: x\n  ansible.builtin.assert:\n    that: [true]\n    no_log: true\n"
        )
        self.assertEqual(
            keyword_problems(document, "t.yml"),
            ["t.yml: ansible.builtin.assert takes no_log inside its arguments"],
        )

    def test_the_check_finds_a_keyword_inside_a_block(self) -> None:
        document = yaml.safe_load(
            "- block:\n    - name: x\n      ansible.builtin.debug:\n        msg: x\n"
            "        when: true\n"
        )
        self.assertEqual(
            keyword_problems(document, "b.yml"),
            ["b.yml: ansible.builtin.debug takes when inside its arguments"],
        )
