# ruff: noqa: S101, D102, ANN401
"""Tests for the whole-host round trip: scenario reading, the playbook derivation, the comparison
and its exclusion rules, the recap reader, the probe, and the whole run against a fake engine.
No test starts a container."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from collections.abc import Sequence
from contextlib import redirect_stdout
from pathlib import Path

import host_roundtrip as rt
import host_roundtrip_probe as probe

PLAYBOOK = """---
- name: A host
  hosts: all
  vars:
    enrolled_host: demo
  roles:
    - role: ../roles/alpha # noqa: role-name[path]
      vars:
        alpha_x: 1
    - role: ../roles/beta # noqa: role-name[path]
    - role: ../roles/gamma # noqa: role-name[path]
"""

# Paths a role writes. No default exclusion rule may ever swallow one of these: a rule that
# does would make a leftover read as clean.
ROLE_STATE = (
    "file:/etc/systemd/system/thing.service",
    "file:/etc/systemd/system/thing.timer.d/10.conf",
    "file:/etc/sudoers.d/50-thing",
    "file:/etc/branchleft/thing.env",
    "file:/opt/branchleft/stack/compose.yml",
    "file:/opt/ansible-runtime/install_runtime.py",
    "file:/usr/local/sbin/thing",
    "file:/var/lib/branchleft/thing/state",
    "file:/etc/ssh/sshd_config.d/01-thing.conf",
    "unit:thing.service",
    "package:acl:arm64",
    "user:thing",
    "group:thing",
)


def tree_with_playbook(root: Path, name: str = "demo") -> Path:
    playbooks = root / "ansible" / "playbooks"
    playbooks.mkdir(parents=True, exist_ok=True)
    (root / "ansible" / "roles").mkdir(exist_ok=True)
    path = playbooks / f"{name}.yml"
    path.write_text(PLAYBOOK, encoding="utf-8")
    return path


class ScenarioTest(unittest.TestCase):
    def write(self, text: str, host: str = "demo") -> Path:
        directory = Path(tempfile.mkdtemp())
        (directory / f"{host}.yml").write_text(text, encoding="utf-8")
        return directory

    def test_reads_every_listed_item_with_its_reason(self) -> None:
        directory = self.write(
            "host: demo\nskip_roles:\n  beta: needs a kernel\ncapabilities:\n  NET_ADMIN: rules\n"
            "extra_vars:\n  a: 1\nexcludes:\n  'file:/x*': made per container\n"
        )
        scenario = rt.load_scenario("demo", directory)
        self.assertEqual(dict(scenario.skip_roles), {"beta": "needs a kernel"})
        self.assertEqual(dict(scenario.extra_vars), {"a": "1"})
        self.assertEqual(scenario.excludes, (("file:/x*", "made per container"),))

    def test_an_item_with_no_reason_is_refused(self) -> None:
        directory = self.write("host: demo\nskip_roles:\n  beta: ''\n")
        with self.assertRaises(rt.RoundTripError):
            rt.load_scenario("demo", directory)

    def test_unknown_key_and_wrong_host_are_refused(self) -> None:
        with self.assertRaises(rt.RoundTripError):
            rt.load_scenario("demo", self.write("host: demo\nskip: {}\n"))
        with self.assertRaises(rt.RoundTripError):
            rt.load_scenario("demo", self.write("host: other\n"))

    def test_a_host_without_a_scenario_is_refused_by_name(self) -> None:
        with self.assertRaisesRegex(rt.RoundTripError, "no scenario for nohost"):
            rt.load_scenario("nohost", Path(tempfile.mkdtemp()))

    def test_every_shipped_scenario_names_roles_of_its_playbook(self) -> None:
        for path in sorted(rt.SCENARIO_DIR.glob("*.yml")):
            if path.name.endswith(".prepare.yml"):
                continue
            host = path.stem
            scenario = rt.load_scenario(host)
            roles = rt.host_roles(rt.ANSIBLE_DIR / "playbooks" / f"{host}.yml")
            self.assertEqual(set(scenario.skip_roles) - set(roles), set(), path.name)


class PlaybookTest(unittest.TestCase):
    def test_skipped_roles_are_left_out_and_the_rest_kept_in_order(self) -> None:
        root = Path(tempfile.mkdtemp())
        source = tree_with_playbook(root)
        dest = source.with_name("demo.roundtrip.yml")
        kept = rt.derive_playbook(source, dest, {"beta"})
        self.assertEqual(kept, ["alpha", "gamma"])
        self.assertEqual(rt.host_roles(dest), ["alpha", "gamma"])
        self.assertIn("alpha_x", dest.read_text(encoding="utf-8"))

    def test_a_skip_that_names_no_role_is_refused(self) -> None:
        root = Path(tempfile.mkdtemp())
        source = tree_with_playbook(root)
        with self.assertRaisesRegex(rt.RoundTripError, "no role"):
            rt.derive_playbook(source, source.with_name("x.yml"), {"nothere"})

    def test_the_real_pinned_image_is_read_by_digest(self) -> None:
        self.assertRegex(rt.pinned_image(), r"@sha256:[0-9a-f]{64}\Z")


class CompareTest(unittest.TestCase):
    def test_equal_states_are_clean(self) -> None:
        state = {"file:/etc/a": "file 0644 0:0 3 sha256=1", "unit:a.service": "enabled"}
        self.assertEqual(rt.compare(state, dict(state), rt.DEFAULT_EXCLUDES), [])

    def test_a_leftover_is_named_and_a_missing_file_and_a_changed_one(self) -> None:
        control = {"file:/etc/same": "x", "file:/etc/gone": "y", "file:/etc/changed": "1"}
        returned = {"file:/etc/same": "x", "unit:new.service": "enabled", "file:/etc/changed": "2"}
        found = {d.name: d.line() for d in rt.compare(returned, control, ())}
        self.assertEqual(set(found), {"unit:new.service", "file:/etc/gone", "file:/etc/changed"})
        self.assertTrue(found["unit:new.service"].startswith("left behind: unit:new.service"))
        self.assertTrue(found["file:/etc/gone"].startswith("missing after return: "))
        self.assertTrue(found["file:/etc/changed"].startswith("differs: "))

    def test_per_container_throwaways_are_excluded_by_the_listed_rules(self) -> None:
        returned = {"file:/etc/machine-id": "a", "file:/etc/ssh/ssh_host_ed25519_key": "a"}
        control = {"file:/etc/machine-id": "b", "file:/etc/ssh/ssh_host_ed25519_key": "b"}
        self.assertEqual(rt.compare(returned, control, rt.DEFAULT_EXCLUDES), [])

    def test_no_default_exclusion_rule_swallows_role_state(self) -> None:
        # Sabotage target: widen a rule (for example to "file:/etc/*") and this goes red, naming it.
        for name in ROLE_STATE:
            for pattern, why in rt.DEFAULT_EXCLUDES:
                self.assertTrue(rt.keep(name, [(pattern, why)]), f"{pattern!r} excludes {name}")

    def test_a_scenario_rule_can_exclude_a_generated_value(self) -> None:
        returned, control = (
            {"file:/etc/branchleft/secret": "a"},
            {"file:/etc/branchleft/secret": "b"},
        )
        rules = (("file:/etc/branchleft/secret", "generated once per container"),)
        self.assertEqual(rt.compare(returned, control, rules), [])
        self.assertEqual(len(rt.compare(returned, control, ())), 1)


class RecapTest(unittest.TestCase):
    OUTPUT = (
        "TASK [r : first] ***\nok: [h]\n\nTASK [r : second] ***\nchanged: [h]\n\n"
        "RUNNING HANDLER [r : Reload] ***\nchanged: [h]\n\nPLAY RECAP ***\n"
        "h                          : ok=5    changed=2    unreachable=0    failed=0    skipped=1\n"
    )

    def test_reads_the_recap_and_names_the_changed_tasks(self) -> None:
        done = rt.parse_apply("older", self.OUTPUT, 0, 1.5)
        self.assertEqual((done.ok, done.changed, done.failed), (5, 2, 0))
        self.assertEqual(done.changed_tasks, ["r : second", "r : Reload"])

    def test_output_with_no_recap_counts_nothing(self) -> None:
        self.assertEqual(rt.parse_apply("x", "boom", 2, 0.1).changed, 0)


class ProbeTest(unittest.TestCase):
    def test_walk_names_type_mode_owner_and_digest_never_a_time(self) -> None:
        root = Path(tempfile.mkdtemp())
        (root / "d").mkdir()
        (root / "d" / "f").write_text("hello", encoding="utf-8")
        (root / "d" / "f").chmod(0o640)
        (root / "l").symlink_to("d/f")
        found = probe.walk([str(root)])
        line = found[f"file:{root}/d/f"]
        self.assertRegex(line, r"^file 0640 \d+:\d+ 5 sha256=[0-9a-f]{64}$")
        self.assertTrue(found[f"file:{root}/l"].endswith("-> d/f"))
        self.assertTrue(found[f"file:{root}/d"].startswith("dir "))

    def test_accounts_drop_the_password_field(self) -> None:
        path = Path(tempfile.mkdtemp()) / "passwd"
        path.write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
        self.assertEqual(
            probe.accounts(str(path), "user"), {"user:root": "0:0:root:/root:/bin/bash"}
        )


class FakeEngine(rt.Engine):
    """An engine that starts nothing and returns scripted states."""

    def __init__(self, states: Sequence[rt.State]) -> None:
        super().__init__({}, "image@sha256:" + "0" * 64, "fake")
        self.states = list(states)
        self.started: list[str] = []

    def refuse_if_busy(self) -> None:
        return None

    def create_network(self) -> None:
        return None

    def remove_network(self) -> None:
        return None

    def start(self, name: str) -> None:
        self.started.append(name)

    def remove(self, name: str) -> None:
        return None

    def probe(self, name: str) -> rt.State:
        return self.states.pop(0)


class FakeRunner(rt.Runner):
    """A runner whose playbook runs succeed without Ansible."""

    def play(self, step: str, tree: rt.Tree, playbook: Path) -> rt.Apply:
        return rt.Apply(step, 0.0, 0, ok=1, changed=1)


class RunTest(unittest.TestCase):
    def run_with(self, states: Sequence[rt.State]) -> rt.Result:
        work = Path(tempfile.mkdtemp())
        trees = []
        for name in ("older", "newer"):
            root = work / name
            tree_with_playbook(root)
            trees.append(rt.Tree(name * 4, root))
        scenario = rt.Scenario("demo", {"beta": "needs a kernel"}, {}, None, {}, ())
        runner = FakeRunner(FakeEngine(states), scenario, trees[0], trees[1], work, {})
        return runner.run()

    def test_a_return_that_restores_everything_is_clean(self) -> None:
        base = {"file:/etc/a": "1"}
        result = self.run_with([base, {**base, "file:/etc/new": "x"}, base, base])
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.newer_changed_names, 1)
        self.assertEqual(result.roles_applied, ["alpha", "gamma"])
        text = rt.render(result)
        self.assertIn("result: clean", text)
        self.assertIn("not proven (skipped role) beta: needs a kernel", text)
        self.assertIn("not proven (container cannot): firewall rules", text)

    def test_a_unit_the_newer_commit_adds_and_the_older_does_not_remove_is_named(self) -> None:
        base = {"file:/etc/a": "1"}
        added = {"unit:new.service": "enabled", "file:/etc/systemd/system/new.service": "f"}
        result = self.run_with([base, {**base, **added}, {**base, **added}, base])
        self.assertEqual(result.verdict, "leftover")
        text = rt.render(result)
        self.assertIn("left behind: unit:new.service = enabled", text)
        self.assertIn("left behind: file:/etc/systemd/system/new.service = f", text)
        self.assertEqual(json.loads(rt.result_json(result))["verdict"], "leftover")


class MainRefusalTest(unittest.TestCase):
    def test_a_remote_engine_is_refused(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            code = rt.main(
                ["--host", "micros1", "--older", "abcdef1", "--newer", "abcdef2"],
                {"DOCKER_HOST": "tcp://elsewhere:2375"},
            )
        self.assertEqual(code, 2)
        self.assertIn("not a local socket", out.getvalue())

    def test_a_commit_that_is_not_an_id_is_refused(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            code = rt.main(["--host", "micros1", "--older", "main", "--newer", "abcdef2"], {})
        self.assertEqual(code, 2)
        self.assertIn("not a commit id", out.getvalue())


if __name__ == "__main__":
    unittest.main()
