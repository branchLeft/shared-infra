"""The tenant_mail_spool role's text and its vendored golden, held without Ansible or Docker.

The container checks are the Molecule scenarios' (CI runs them). These read the role's own files,
so a change that drops a firewall check, loosens the input gate, writes the token as a value, moves
the switch's gate, or edits the golden by one byte is red here, and the test names it.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import sys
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

    def test_golden_image_is_the_shim_that_reads_the_drain_token_hash(self) -> None:
        # Commit 02f1abd (ghost-platform a22210a6) is the first shim whose config accepts
        # SHIM_DRAIN_TOKEN_SHA256. Older images (a2c3a9b) require SHIM_DRAIN_TOKEN and exit at
        # config load with "Missing required environment variable SHIM_DRAIN_TOKEN".
        self.assertIn(
            "ghcr.io/branchleft/mailgun-shim:02f1abd42cee2064d16ceaeb76a45fc719e57775@sha256:",
            GOLDEN.read_text(),
        )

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
        # The retire writes no file: only a read of the drop-in, the systemd action, the container's
        # own stop and read-back, and the gauge taken away, each gated on the drop-in being there.
        for writer in ("ansible.builtin.copy", "ansible.builtin.template"):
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


class SiteKeyGaugeTests(unittest.TestCase):
    """The gauge of sites without a key: one path for program and role, gone with the spool."""

    def test_the_path_is_the_program_s_own(self) -> None:
        program = (ROLE.parent / "tenant_entry/files/branchleft_mail_key.py").read_text()
        path = yaml.safe_load(VARS.read_text())["tenant_mail_spool_key_metrics_file"]
        directory, name = path.rsplit("/", 1)
        self.assertIn(f'metrics_dir: str = "{directory}"', program)
        self.assertIn(f'METRICS_FILE: Final = "{name}"', program)

    def test_a_site_without_a_key_keeps_the_second_run_from_being_clean(self) -> None:
        # Guard: with the alarm unread, a refused site must still turn its server's delivery red.
        source = ROLE.parent / "tenant_entry/files/branchleft_mail_key.py"
        spec = importlib.util.spec_from_file_location("branchleft_mail_key", source)
        if spec is None or spec.loader is None:
            self.fail("the mail key module cannot be loaded")
        program = importlib.util.module_from_spec(spec)
        sys.modules["branchleft_mail_key"] = program
        spec.loader.exec_module(program)
        step = next(
            task
            for task in _tasks(yaml.safe_load(APPLY.read_text()))
            if task.get("register") == "tenant_mail_spool_keys"
        )
        match = re.fullmatch(
            r"tenant_mail_spool_keys\.stdout is search\('(.+)'\)", step["changed_when"]
        )
        if match is None:
            self.fail("the step no longer reads its counts from the program's output")
        for reason in program.REASONS:
            with self.subTest(reason=reason):
                line = " ".join(f"{name}={int(name == reason)}" for name in program.REASONS)
                wanted = reason == "written" or reason.startswith(("refused-", "failed-"))
                self.assertEqual(re.search(match.group(1), line) is not None, wanted)

    def test_a_spool_switched_off_takes_only_its_gauge_away(self) -> None:
        files = [t for t in yaml.safe_load(RETIRE.read_text()) if "ansible.builtin.file" in t]
        self.assertEqual(
            [(t["ansible.builtin.file"], t["when"]) for t in files],
            [
                (
                    {"path": "{{ tenant_mail_spool_key_metrics_file }}", "state": "absent"},
                    "tenant_mail_spool_retire_dropin.stat.exists",
                )
            ],
        )


class UnitStateRefusalSaysWhy(unittest.TestCase):
    """A failed start is refused by name with the unit's own result, not 'nothing'.

    The apply that failed on app-t1 said only "The start said: nothing": the start task runs with
    failed_when: false, so its message is empty on a failed unit, and the unit's Result and
    ExecMainStatus (which say why it stopped) were read but never printed.
    """

    def test_the_unit_state_refusal_names_the_units_result_and_exit_status(self) -> None:
        tasks = yaml.safe_load(READBACK.read_text())
        refusal = next(
            t
            for t in tasks
            if str(t.get("name", "")).startswith("Refuse a spool unit that is not active")
        )
        message = str(refusal["ansible.builtin.assert"]["fail_msg"])
        self.assertIn("tenant_mail_spool_unit_state.status.Result", message)
        self.assertIn("tenant_mail_spool_unit_state.status.ExecMainStatus", message)
