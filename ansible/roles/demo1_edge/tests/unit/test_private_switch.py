"""Tests of the demo edge's switches: off by default, the private switch, and what closing and opening do.

They read the role's own files, so a change that removes a refusal, a removal or a restart rule is red here,
before any host is touched. Molecule runs the same paths on a container in CI.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

ROLE = Path(__file__).resolve().parent.parent.parent
TASKS = ROLE / "tasks"


def load(path: Path) -> object:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def tasks_of(name: str) -> list[dict]:
    loaded = load(TASKS / name)
    if not isinstance(loaded, list):
        raise AssertionError(f"{name} is not a task list")
    return [task for task in loaded if isinstance(task, dict)]


def text_of(name: str) -> str:
    return (TASKS / name).read_text(encoding="utf-8")


def include_target(task: dict) -> str | None:
    value = task.get("ansible.builtin.include_tasks", task.get("include_tasks"))
    return value if isinstance(value, str) else None


def find(tasks: list[dict], module: str) -> list[dict]:
    return [task for task in tasks if module in task]


class SwitchDefaultsTests(unittest.TestCase):
    def test_private_switch_is_on_and_open_switch_is_off(self) -> None:
        defaults = load(ROLE / "defaults" / "main.yml")
        self.assertIs(defaults["demo1_edge_private"], True)
        self.assertIs(defaults["demo1_edge_open"], False)
        self.assertIs(defaults["demo1_edge_enabled"], True)

    def test_argument_spec_declares_the_private_switch_on_by_default(self) -> None:
        spec = load(ROLE / "meta" / "argument_specs.yml")
        options = spec["argument_specs"]["main"]["options"]
        self.assertEqual(options["demo1_edge_private"]["type"], "bool")
        self.assertIs(options["demo1_edge_private"]["default"], True)

    def test_the_image_pattern_takes_the_pin_file_name(self) -> None:
        constants = load(ROLE / "vars" / "main.yml")
        import re
        pattern = constants["demo1_edge_pin_pattern"]
        self.assertIsNotNone(re.match(pattern, "branchleft/demo-edge@sha256:" + "0" * 64))
        self.assertIsNone(re.match(pattern, "Demo-Edge@sha256:" + "0" * 64))

    def test_the_candidate_is_the_front_doors(self) -> None:
        constants = load(ROLE / "vars" / "main.yml")
        self.assertEqual(constants["demo1_edge_candidate"], "/var/lib/branchleft/demo-candidates/front-door.Caddyfile")

    def test_the_slot_limit_is_every_slot(self) -> None:
        constants = load(ROLE / "vars" / "main.yml")
        self.assertEqual(constants["demo1_edge_private_max_slots"], 7)

    def test_the_vendored_go_live_takes_every_slot_the_role_names(self) -> None:
        # The role's slot limit and the go-live program it runs must agree: a cap below seven refuses a list
        # of seven slots after the role has passed (ghost-platform demo_go_live.py, OWN_TRIAL_MAX_SLOTS).
        source = (ROLE.parent / "demo1_build" / "files" / "ghost-platform" / "demo-host" / "provision" / "demo_go_live.py").read_text(encoding="utf-8")
        cap = re.search(r"^OWN_TRIAL_MAX_SLOTS = (\d+)$", source, re.MULTILINE)
        self.assertIsNotNone(cap)
        constants = load(ROLE / "vars" / "main.yml")
        self.assertGreaterEqual(int(cap.group(1)), constants["demo1_edge_private_max_slots"])
        build = load(ROLE.parent / "demo1_build" / "defaults" / "main.yml")
        self.assertLessEqual(len(build["demo1_build_edge_slots"]), int(cap.group(1)))


class PlanRefusalsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.main = tasks_of("main.yml")
        self.install_index = next(i for i, t in enumerate(self.main) if include_target(t) == "_install.yml")

    def test_both_switches_true_is_refused_before_any_install_task(self) -> None:
        both = [i for i, t in enumerate(self.main) if "ansible.builtin.assert" in t and "not ((demo1_edge_open | bool) and (demo1_edge_private | bool))" in t["ansible.builtin.assert"]["that"]]
        self.assertEqual(len(both), 1)
        self.assertLess(both[0], self.install_index)
        self.assertNotIn("when", self.main[both[0]])

    def test_private_slot_list_is_checked_before_any_install_task(self) -> None:
        checks = [i for i, t in enumerate(self.main) if "ansible.builtin.assert" in t and any("demo1_edge_private_max_slots" in c for c in t["ansible.builtin.assert"]["that"])]
        self.assertEqual(len(checks), 1)
        self.assertLess(checks[0], self.install_index)
        self.assertEqual(self.main[checks[0]].get("when"), "demo1_edge_private | bool")

    def test_a_refusal_for_both_switches_says_so_in_plain_words(self) -> None:
        refusal = next(t for t in self.main if "ansible.builtin.assert" in t and "demo1_edge_open and demo1_edge_private cannot both be true" in t["ansible.builtin.assert"].get("fail_msg", ""))
        self.assertIn("Nothing was written", refusal["ansible.builtin.assert"]["fail_msg"])


class ClosingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.close = tasks_of("_close.yml")
        self.install = tasks_of("_install.yml")

    def test_closing_is_reached_only_when_neither_switch_is_on(self) -> None:
        include = next(t for t in self.install if include_target(t) == "_close.yml")
        self.assertEqual(include["when"], "not (demo1_edge_open | bool) and not (demo1_edge_private | bool)")

    def test_closing_removes_the_live_caddyfile(self) -> None:
        removals = [t for t in find(self.close, "ansible.builtin.file") if t["ansible.builtin.file"].get("state") == "absent"]
        self.assertEqual(len(removals), 1)
        self.assertEqual(removals[0]["ansible.builtin.file"]["path"], "{{ demo1_edge_live_caddyfile }}")

    def test_closing_stops_and_disables_the_edge(self) -> None:
        stops = find(self.close, "ansible.builtin.systemd_service")
        self.assertEqual(len(stops), 1)
        self.assertEqual(stops[0]["ansible.builtin.systemd_service"]["state"], "stopped")
        self.assertIs(stops[0]["ansible.builtin.systemd_service"]["enabled"], False)

    def test_closing_needs_no_token_candidate_or_image(self) -> None:
        text = text_of("_close.yml")
        self.assertNotIn("demo1_edge_token_file", text)
        self.assertNotIn("demo1_edge_candidate", text)
        self.assertNotIn("demo1_edge_image", text)


class OpeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.open_tasks = tasks_of("_open.yml")
        self.install = tasks_of("_install.yml")

    def test_opening_is_reached_for_either_switch(self) -> None:
        include = next(t for t in self.install if include_target(t) == "_open.yml")
        self.assertEqual(include["when"], "demo1_edge_open | bool or demo1_edge_private | bool")

    def test_the_private_switch_runs_go_live_with_the_own_trial_flag(self) -> None:
        argv = next(t for t in self.open_tasks if "ansible.builtin.set_fact" in t and "demo1_edge_go_live_argv" in t["ansible.builtin.set_fact"])
        text = argv["ansible.builtin.set_fact"]["demo1_edge_go_live_argv"]
        self.assertIn("demo1_edge_own_trial_args if (demo1_edge_private | bool)", text)
        own = next(t for t in self.open_tasks if "ansible.builtin.set_fact" in t and "demo1_edge_own_trial_args" in t["ansible.builtin.set_fact"])
        self.assertIn("--own-trial-only", own["ansible.builtin.set_fact"]["demo1_edge_own_trial_args"])
        self.assertIn("['none']", own["ansible.builtin.set_fact"]["demo1_edge_own_trial_args"])

    def test_the_judged_image_must_be_the_one_the_pin_file_names(self) -> None:
        text = text_of("_open.yml")
        self.assertIn("demo1_edge_pin_file", text)
        self.assertIn("'DEMO_EDGE_IMAGE=' ~ demo1_edge_image", text)

    def test_go_live_refusal_stops_the_apply_with_its_own_message(self) -> None:
        refusal = [t for t in self.open_tasks if "ansible.builtin.fail" in t]
        self.assertEqual(len(refusal), 1)
        self.assertIn("demo1_edge_go_live.stderr", refusal[0]["ansible.builtin.fail"]["msg"])
        self.assertIn("demo1_edge_go_live.rc != 0", refusal[0]["when"])


class CheckModeCandidateTests(unittest.TestCase):
    """The candidate Caddyfile is written only by apply, so the refusal on its absence must not run in check mode."""

    def test_refusing_a_missing_candidate_is_skipped_in_check_mode(self) -> None:
        # Sabotage check: without the when clause this test is red.
        tasks = tasks_of("_open.yml")
        refusals = [t for t in tasks if "ansible.builtin.assert" in t and "demo1_edge_candidate_stat" in str(t["ansible.builtin.assert"].get("that"))]
        self.assertEqual(len(refusals), 1)
        self.assertEqual(refusals[0].get("when"), "not ansible_check_mode")


class ValidateRunsCaddyTests(unittest.TestCase):
    """The image's caddy binary carries cap_net_bind_service, so the kernel refuses to start it without that capability."""

    def test_every_caddy_container_keeps_the_capability_its_binary_carries(self) -> None:
        # Seen with the real image's binary: without it, "exec /usr/bin/caddy: operation not permitted" and exit 255.
        runs = [
            t["ansible.builtin.command"]["argv"]
            for block in tasks_of("_open.yml")
            for t in block.get("block", [])
            if "validate" in t.get("ansible.builtin.command", {}).get("argv", [])
        ]
        self.assertEqual(len(runs), 1)
        argv = runs[0]
        self.assertEqual(argv[argv.index("--cap-drop") + 1], "ALL")
        self.assertEqual(argv[argv.index("--cap-add") + 1], "NET_BIND_SERVICE")


class ImageNotLoadedTests(unittest.TestCase):
    """An image that is not on the host yet is a wait: the role ends before any write. Another docker error refuses."""

    WHEN = "demo1_edge_image_inspect.rc != 0 and 'No such image' in (demo1_edge_image_inspect.stderr | default(''))"

    def test_the_wait_comes_before_the_refusal_of_a_missing_candidate(self) -> None:
        # demo1_build stages no candidate without the image, so judged first it refused a host that should wait.
        tasks = tasks_of("_open.yml")
        end = next(i for i, t in enumerate(tasks) if t.get("ansible.builtin.meta") == "end_role")
        refusal = next(i for i, t in enumerate(tasks) if t["name"] == "Refuse a missing candidate Caddyfile")
        self.assertLess(end, refusal)

    def test_the_role_ends_only_for_no_such_image_and_before_the_refusal_and_any_write(self) -> None:
        tasks = tasks_of("_open.yml")
        ends = [i for i, t in enumerate(tasks) if t.get("ansible.builtin.meta") == "end_role"]
        self.assertEqual(len(ends), 1, "_open.yml does not end the role for an image that is not loaded")
        end = ends[0]
        self.assertEqual(tasks[end]["when"], [self.WHEN, "not (demo1_edge_wait_live_stat.stat.exists | default(false))"])
        refusal = next(i for i, t in enumerate(tasks) if t["name"].startswith("Refuse an image that is not loaded"))
        write = next(i for i, t in enumerate(tasks) if "ansible.builtin.file" in t)
        self.assertLess(end, refusal)
        self.assertLess(refusal, write)


class SwitchOffTests(unittest.TestCase):
    """A switch that is off must leave no running edge: a run with it off, or a revert of the enabling change,
    stops and disables the unit, so a later reboot starts nothing."""

    def setUp(self) -> None:
        self.main = tasks_of("main.yml")

    def test_a_switch_off_stops_and_disables_a_running_edge(self) -> None:
        stops = [t for t in self.main if "ansible.builtin.systemd_service" in t]
        self.assertEqual(len(stops), 1)
        task = stops[0]
        self.assertCountEqual(
            task["when"],
            [
                "not (demo1_edge_enabled | bool)",
                "demo1_edge_unit_stat.stat.exists | default(false)",
                "not ansible_check_mode",
            ],
        )
        self.assertEqual(task["ansible.builtin.systemd_service"]["state"], "stopped")
        self.assertIs(task["ansible.builtin.systemd_service"]["enabled"], False)

    def test_the_switch_off_stop_looks_for_the_unit_first(self) -> None:
        look = [t for t in self.main if "ansible.builtin.stat" in t]
        self.assertEqual(len(look), 1)
        self.assertEqual(look[0]["ansible.builtin.stat"]["path"], "{{ demo1_edge_unit_dest }}")


class RestartTests(unittest.TestCase):
    def setUp(self) -> None:
        self.install = tasks_of("_install.yml")

    def test_the_edge_restarts_when_what_it_loaded_differs_from_the_live_caddyfile(self) -> None:
        enable = next(t for t in self.install if "ansible.builtin.systemd_service" in t and "enabled" in t["ansible.builtin.systemd_service"])
        state = enable["ansible.builtin.systemd_service"]["state"]
        self.assertIn("demo1_edge_needs_restart", state)
        self.assertNotIn("demo1_edge_live_changed", state)
        self.assertIn("restarted", state)
        self.assertIn("started", state)
        self.assertNotIn("demo1_edge_unit_result", state)

    def test_the_needs_restart_flag_compares_the_loaded_copy_with_the_live_file(self) -> None:
        flag = next(t for t in self.install if "ansible.builtin.set_fact" in t and "demo1_edge_needs_restart" in t["ansible.builtin.set_fact"])
        text = flag["ansible.builtin.set_fact"]["demo1_edge_needs_restart"]
        self.assertIn("demo1_edge_loaded_stat.stat.checksum", text)
        self.assertIn("demo1_edge_live_stat.stat.checksum", text)
        self.assertIn("demo1_edge_loaded_stat.stat.exists", text)

    def test_the_loaded_copy_is_written_only_after_the_edge_is_enabled(self) -> None:
        enable = next(i for i, t in enumerate(self.install) if "ansible.builtin.systemd_service" in t and "enabled" in t["ansible.builtin.systemd_service"])
        copies = [i for i, t in enumerate(self.install) if "ansible.builtin.copy" in t and t["ansible.builtin.copy"].get("dest") == "{{ demo1_edge_loaded_caddyfile }}"]
        self.assertEqual(len(copies), 1)
        self.assertGreater(copies[0], enable)
        self.assertIs(self.install[copies[0]]["ansible.builtin.copy"]["remote_src"], True)

    def test_the_loaded_copy_lives_in_the_state_directory(self) -> None:
        constants = load(ROLE / "vars" / "main.yml")
        self.assertEqual(constants["demo1_edge_loaded_caddyfile"], "{{ demo1_edge_state_dir }}/loaded.Caddyfile")
        self.assertEqual(constants["demo1_edge_loaded_pin"], "{{ demo1_edge_state_dir }}/loaded.image.env")

    def test_a_new_digest_in_the_pin_restarts_the_edge(self) -> None:
        # Sabotage check: removing the pin comparison from the restart rule turns this red.
        text = text_of("_install.yml")
        self.assertIn("demo1_edge_pin_stat.stat.checksum", text)
        self.assertIn("demo1_edge_loaded_pin_stat.stat.checksum", text)
        rule = next(t for t in self.install if t.get("name", "").startswith("Note whether the edge must restart"))
        self.assertIn("demo1_edge_loaded_pin_stat", rule["ansible.builtin.set_fact"]["demo1_edge_needs_restart"])

    def test_the_pin_the_edge_runs_is_recorded_after_it_starts(self) -> None:
        enable = next(i for i, t in enumerate(self.install) if "ansible.builtin.systemd_service" in t)
        copies = [i for i, t in enumerate(self.install) if "ansible.builtin.copy" in t and t["ansible.builtin.copy"].get("dest") == "{{ demo1_edge_loaded_pin }}"]
        self.assertEqual(len(copies), 1)
        self.assertGreater(copies[0], enable)
        self.assertEqual(self.install[copies[0]]["ansible.builtin.copy"]["src"], "{{ demo1_edge_pin_file }}")

    def test_a_replaced_token_restarts_the_edge(self) -> None:
        # Sabotage check: removing the token comparison from the restart rule turns this red.
        rule = next(t for t in self.install if t.get("name", "").startswith("Note whether the edge must restart"))
        text = rule["ansible.builtin.set_fact"]["demo1_edge_needs_restart"]
        self.assertIn("demo1_edge_loaded_token_time_raw", text)
        self.assertIn("demo1_edge_token_time_stat.stat.mtime", text)

    def test_the_token_is_looked_at_by_its_time_alone(self) -> None:
        token = "{{ demo1_edge_token_file }}"
        readers = [t for t in self.install if token in str(t)]
        self.assertEqual(len(readers), 1)
        stat = readers[0]["ansible.builtin.stat"]
        self.assertEqual([stat[k] for k in ("get_checksum", "get_mime", "get_attributes", "follow")], [False] * 4)

    def test_the_tokens_time_is_recorded_after_the_edge_starts(self) -> None:
        enable = next(i for i, t in enumerate(self.install) if "enabled" in t.get("ansible.builtin.systemd_service", {}))
        dest = "{{ demo1_edge_loaded_token_time }}"
        copies = [i for i, t in enumerate(self.install) if t.get("ansible.builtin.copy", {}).get("dest") == dest]
        self.assertEqual(len(copies), 1)
        self.assertGreater(copies[0], enable)
        # A plan must show the pending restart, or the release finds no change and never applies to this host.
        self.assertNotIn("not ansible_check_mode", self.install[copies[0]]["when"])


if __name__ == "__main__":
    unittest.main()
