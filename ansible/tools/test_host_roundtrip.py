# docs-lint-disable-next-line DL009 ruff rule codes, not ticket ids
# ruff: noqa: S101, D102, ANN401, S603, S607, TRY003
"""Tests for the whole-host round trip: scenario reading, the playbook derivation, the comparison
and its exclusion rules, the recap reader, the probe, and the whole run against a fake engine.
No test starts a container.

Every guard that keeps a failed or partial capture from reading as `clean` has a sabotage test: the
same check runs against the real code (green) and against a stand-in with the guard removed, which
must be red, and the red names the mechanism."""

from __future__ import annotations

import fnmatch
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable, Mapping, Sequence
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_probe as probe
import skipped_reach

PLAYBOOK = "\n".join(
    [
        "---",
        "- name: A host",
        "  hosts: all",
        "  vars:",
        "    enrolled_host: demo",
        "  roles:",
        "    - role: ../roles/alpha # noqa: role-name[path]",
        "      vars:",
        "        alpha_x: 1",
        "    - role: ../roles/beta # noqa: role-name[path]",
        "    - role: ../roles/gamma # noqa: role-name[path]",
        "",
    ]
)

# Paths a role could plausibly write, each with how the capture must treat it. No default
# exclusion rule and no excluded tree may ever hide one: a rule that does would make a leftover
# read as clean. `full` is read with its content; `dirs` and `names` are the listed exceptions.
SENTINELS = (
    ("/etc/sudoers.d/50-thing", "full"),
    ("/etc/sudoers.d/x-", "full"),
    ("/etc/cron.d/thing", "full"),
    ("/etc/apt/sources.list.d/thing.sources", "full"),
    ("/etc/apt/keyrings/thing.gpg", "full"),
    ("/etc/apt/apt.conf.d/50thing", "full"),
    ("/root/.ssh/authorized_keys", "full"),
    ("/root/.profile", "full"),
    ("/root/.config/thing/conf", "full"),
    ("/home/x/.ssh/authorized_keys", "full"),
    ("/home/x/.bashrc", "full"),
    ("/etc/systemd/system/thing.service", "full"),
    ("/etc/systemd/system/x-", "full"),
    ("/etc/systemd/system/thing.timer.d/10.conf", "full"),
    ("/etc/systemd/system/multi-user.target.wants/thing.service", "full"),
    ("/etc/ssh/sshd_config", "full"),
    ("/etc/ssh/sshd_config.d/01-thing.conf", "full"),
    ("/etc/ssh/authorized_keys.d/thing", "full"),
    ("/etc/ssl/certs/thing-ca.crt", "full"),
    ("/etc/branchleft/thing.env", "full"),
    ("/etc/branchleft/token", "full"),
    ("/etc/hosts", "full"),
    ("/etc/hostname", "full"),
    ("/etc/resolv.conf", "full"),
    ("/usr/local/sbin/thing", "full"),
    ("/usr/local/lib/python3/thing.py", "full"),
    ("/usr/bin/docker", "full"),
    ("/usr/lib/systemd/system/thing.service", "full"),
    ("/usr/lib/systemd/user/thing.service", "full"),
    ("/usr/lib/tmpfiles.d/thing.conf", "full"),
    ("/usr/share/keyrings/thing.gpg", "full"),
    ("/opt/branchleft/stack/compose.yml", "full"),
    ("/opt/branchleft/stack/__pycache__x", "full"),
    ("/opt/ansible-runtime/install_runtime.py", "full"),
    ("/var/lib/branchleft/thing/state", "full"),
    ("/var/lib/pull-trigger/last-applied", "full"),
    ("/var/lib/storage-gateway/spool", "full"),
    ("/var/spool/cron/crontabs/thing", "full"),
    ("/var/log/pull-trigger", "dirs"),
    ("/var/lib/systemd/linger/thing", "names"),
    ("/var/lib/fail2ban/fail2ban.sqlite3", "names"),
    ("/var/lib/fail2ban/jail-state", "full"),
    ("/var/lib/fail2ban/fail2ban.sqlite3-wal", "full"),
    ("/srv/thing/data", "full"),
    ("/mnt/thing", "full"),
    ("/boot/thing", "full"),
)
# A widened rule or tree for each of these must turn the property test red.
SENTINEL_ROOTS = (
    "/etc",
    "/etc/sudoers.d",
    "/etc/cron.d",
    "/etc/apt",
    "/etc/apt/keyrings",
    "/etc/systemd/system",
    "/etc/ssl/certs",
    "/etc/ssh",
    "/etc/branchleft",
    "/root",
    "/root/.ssh",
    "/home",
    "/home/x/.ssh",
    "/usr/local",
    "/usr/bin",
    "/usr/lib/systemd",
    "/usr/share/keyrings",
    "/opt",
    "/opt/branchleft",
    "/var/lib",
    "/var/lib/branchleft",
    "/var/lib/pull-trigger",
    "/var/lib/fail2ban",
    "/var/spool",
    "/srv",
)

OK_UNIT_FILES = "ssh.service enabled enabled\ncron.service enabled enabled\n"
OK_UNITS = "ssh.service loaded active running OpenSSH\ncron.service loaded active running Cron\n"
OK_DPKG = "acl 2.3 arm64\nsudo 1.9 arm64\n"


def complete_state(extra: Mapping[str, str] | None = None) -> rt.State:
    """A state that passes the completeness check, as a real host's does."""
    state = {f"file:/usr/share/doc/f{i}": f"file 0644 0:0 1 sha256={i}" for i in range(1000)}
    state |= {f"unit:u{i}.service": "enabled-state=enabled" for i in range(20)}
    state |= {f"package:p{i}:arm64": "1.0" for i in range(50)}
    state |= {f"user:u{i}": "1:1" for i in range(5)}
    state |= {f"group:g{i}": "1" for i in range(5)}
    state |= {name: "x" for name in rt.ANCHORS}
    state[probe.LAYER_KEY] = probe.LAYER_ABSENT
    return {**state, **(extra or {})}


def tree_with_playbook(root: Path, name: str = "demo") -> Path:
    playbooks = root / "ansible" / "playbooks"
    playbooks.mkdir(parents=True, exist_ok=True)
    (root / "ansible" / "roles").mkdir(exist_ok=True)
    path = playbooks / f"{name}.yml"
    path.write_text(PLAYBOOK, encoding="utf-8")
    return path


def refuses(test: unittest.TestCase, call: Callable[[], object], mechanism: str) -> None:
    """Fail, naming the mechanism, unless the call refuses with a CaptureError of either module."""
    try:
        call()
    except (probe.CaptureError, rt.CaptureError):
        return
    test.fail(f"fail-open: {mechanism}")


class ScenarioTest(unittest.TestCase):
    def write(self, text: str, host: str = "demo") -> Path:
        directory = Path(tempfile.mkdtemp())
        (directory / f"{host}.yml").write_text(text, encoding="utf-8")
        return directory

    def test_reads_every_listed_item_with_its_reason(self) -> None:
        directory = self.write(
            "host: demo\nskip_roles:\n  beta: needs a kernel\ncapabilities:\n  NET_ADMIN: rules\n"
            "extra_vars:\n  a: 1\nexcludes:\n  'file:/x': made per container\n"
            "excluded_trees:\n  /srv/scratch: a scratch\nnames_only_trees:\n  /var/lib/d: per run\n"
        )
        scenario = rt.load_scenario("demo", directory)
        self.assertEqual(dict(scenario.skip_roles), {"beta": "needs a kernel"})
        self.assertEqual(dict(scenario.extra_vars), {"a": "1"})
        self.assertEqual(scenario.excludes, (("file:/x", "made per container"),))
        self.assertEqual(scenario.excluded_trees, (("/srv/scratch", "a scratch"),))
        self.assertEqual(scenario.names_only_trees, (("/var/lib/d", "per run"),))

    def test_an_item_with_no_reason_is_refused(self) -> None:
        for text in (
            "host: demo\nskip_roles:\n  beta: ''\n",
            "host: demo\nexcluded_trees:\n  /srv/x: ''\n",
            "host: demo\nnames_only_trees:\n  /srv/x: ''\n",
        ):
            with self.assertRaises(rt.RoundTripError):
                rt.load_scenario("demo", self.write(text))

    def test_a_rule_that_names_no_kind_and_a_bad_tree_are_refused(self) -> None:
        for text in (
            "host: demo\nexcludes:\n  '*': hides everything\n",
            "host: demo\nexcludes:\n  '**/x': hides across kinds\n",
            "host: demo\nexcluded_trees:\n  relative/path: no\n",
            "host: demo\nexcluded_trees:\n  /: the whole filesystem\n",
            "host: demo\nnames_only_trees:\n  /srv/../etc: dot dot\n",
        ):
            with self.assertRaises(rt.RoundTripError, msg=text):
                rt.load_scenario("demo", self.write(text))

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

    def test_every_shipped_scenario_rule_is_an_exact_path_or_one_segment(self) -> None:
        for path in sorted(rt.SCENARIO_DIR.glob("*.yml")):
            if path.name.endswith(".prepare.yml"):
                continue
            for pattern, _ in rt.load_scenario(path.stem).excludes:
                self.assertEqual(single_segment_problem(pattern), "", f"{path.name}: {pattern}")

    def test_only_the_app1_appt1_db1_dbt1_edge1_edget_and_ops1_scenarios_carry_nested_docker(
        self,
    ) -> None:
        # nested_docker grants the test container SYS_ADMIN and unconfined seccomp and apparmor on
        # whatever machine runs the tool, so each carrier is named here by hand.
        # Sabotage: give micros1 a nested_docker key and this goes red naming it.
        carriers = sorted(
            path.stem
            for path in rt.SCENARIO_DIR.glob("*.yml")
            if not path.name.endswith(".prepare.yml") and rt.load_scenario(path.stem).nested_docker
        )
        self.assertEqual(carriers, ["app1", "appt1", "db1", "dbt1", "edge1", "edget", "ops1"])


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

    def test_a_skipped_role_absent_here_but_present_at_the_other_commit_is_not_an_error(
        self,
    ) -> None:
        root = Path(tempfile.mkdtemp())
        source = tree_with_playbook(root)
        dest = source.with_name("x.yml")
        kept = rt.derive_playbook(source, dest, {"delta"}, peer=["alpha", "delta"])
        self.assertEqual(kept, ["alpha", "beta", "gamma"])
        self.assertEqual(
            rt.absent_role_notes(
                "older", {"delta"}, ["alpha", "beta", "gamma"], ["alpha", "delta"]
            ),
            ["delta: role absent at older"],
        )

    def test_a_skipped_role_absent_at_both_commits_is_still_refused(self) -> None:
        root = Path(tempfile.mkdtemp())
        source = tree_with_playbook(root)
        with self.assertRaisesRegex(rt.RoundTripError, "no role"):
            rt.derive_playbook(source, source.with_name("x.yml"), {"delta"}, peer=["epsilon"])

    def test_a_skipped_role_present_at_both_commits_leaves_no_note(self) -> None:
        self.assertEqual(
            rt.absent_role_notes("newer", {"beta"}, ["alpha", "beta"], ["beta", "gamma"]), []
        )

    def test_the_real_pinned_image_is_read_by_digest(self) -> None:
        self.assertRegex(rt.pinned_image(), r"@sha256:[0-9a-f]{64}\Z")


def single_segment_problem(pattern: str) -> str:
    """Return what is wrong with a rule that is not an exact path or one segment with a wildcard."""
    path = pattern.split(":", maxsplit=1)[1]
    if "**" in path:
        return "crosses directories"
    head, _, last = path.rpartition("/")
    if any(c in head for c in "*?["):
        return "a wildcard in a directory name"
    if "[" in last:
        return "a character class"
    return ""


def hides(excludes: Sequence[tuple[str, str]], policy: probe.Policy) -> str | None:
    """Return a description of the first sentinel path a rule or an excluded tree hides."""
    for path, expected in SENTINELS:
        for pattern, _ in excludes:
            if not rt.keep(f"file:{path}", [(pattern, "")]):
                return f"rule {pattern!r} hides {path}"
        if probe.hidden(path, policy):
            return f"an excluded tree hides {path}"
        if probe.treatment(path, policy) != expected:
            return f"{path} is captured as {probe.treatment(path, policy)}, not {expected}"
    return None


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
        names = (
            "file:/etc/machine-id",
            "file:/etc/ssh/ssh_host_ed25519_key",
            "file:/etc/passwd-",
            "file:/etc/shadow-",
        )
        returned = dict.fromkeys(names, "a")
        control = dict.fromkeys(names, "b")
        self.assertEqual(rt.compare(returned, control, rt.DEFAULT_EXCLUDES), [])

    def test_every_default_rule_is_an_exact_path_or_one_segment_with_a_reason(self) -> None:
        for pattern, why in rt.DEFAULT_EXCLUDES:
            self.assertTrue(pattern.startswith("file:/"), pattern)
            self.assertTrue(why.strip(), pattern)
            self.assertEqual(single_segment_problem(pattern), "", pattern)

    def test_a_star_stays_inside_one_path_segment(self) -> None:
        # Sabotage target: let `*` cross `/` (as fnmatch does) and this goes red, naming it.
        self.assertTrue(
            rt.keep("file:/etc/sudoers.d/x-", [("file:/etc/*-", "")]), "a star crossed a slash"
        )
        self.assertTrue(rt.keep("file:/etc/ssh/a/ssh_host_x", [("file:/etc/ssh/ssh_host_*", "")]))
        self.assertFalse(rt.keep("file:/etc/passwd-", [("file:/etc/*-", "")]))
        self.assertFalse(rt.keep("file:/srv/a/b", [("file:/srv/**", "")]))

    def test_sabotage_a_crossing_star_is_red(self) -> None:
        def crossing(pattern: str) -> object:
            import re

            return re.compile(fnmatch.translate(pattern))

        with (
            mock.patch.object(rt, "pattern_regex", crossing),
            self.assertRaisesRegex(AssertionError, "a star crossed a slash"),
        ):
            self.test_a_star_stays_inside_one_path_segment()

    def test_no_default_exclusion_rule_or_tree_swallows_a_path_a_role_writes(self) -> None:
        # Sabotage target: widen a rule or a tree to cover any sentinel and this goes red.
        self.assertIsNone(hides(rt.DEFAULT_EXCLUDES, probe.make_policy()))

    def test_the_shipped_scenario_does_not_hide_a_sentinel_other_than_its_listed_names(
        self,
    ) -> None:
        scenario = rt.load_scenario("micros1")
        policy = probe.make_policy(rt.probe_policy(scenario))
        listed = {pattern for pattern, _ in LISTED_PER_HOST}
        self.assertEqual({p for p, _ in scenario.excludes if p in listed}, listed)
        self.assertIsNone(hides([r for r in scenario.excludes if r[0] not in listed], policy))

    def test_sabotage_widening_any_rule_to_a_sentinel_root_is_red(self) -> None:
        for root in SENTINEL_ROOTS:
            widened = (*rt.DEFAULT_EXCLUDES, (f"file:{root}/**", "widened"))
            found = hides(widened, probe.make_policy())
            self.assertIsNotNone(found, f"a rule over {root} went unseen")
            self.assertIn("hides", found or "")

    def test_sabotage_a_one_segment_rule_over_a_directory_with_a_sentinel_is_red(self) -> None:
        for directory in ("/etc", "/etc/ssh", "/etc/sudoers.d", "/root", "/usr/bin"):
            widened = (*rt.DEFAULT_EXCLUDES, (f"file:{directory}/*", "widened"))
            self.assertIsNotNone(hides(widened, probe.make_policy()), directory)

    def test_sabotage_excluding_any_sentinel_root_as_a_tree_is_red(self) -> None:
        for root in SENTINEL_ROOTS:
            policy = probe.make_policy({"excluded_trees": [root]})
            found = hides(rt.DEFAULT_EXCLUDES, policy)
            self.assertIsNotNone(found, f"an excluded tree {root} went unseen")

    def test_sabotage_a_tree_read_without_content_is_red(self) -> None:
        for root in (
            "/etc/sudoers.d",
            "/usr/local",
            "/opt/branchleft",
            "/root",
            "/var/lib/fail2ban",
        ):
            policy = probe.make_policy({"names_only_trees": [root]})
            self.assertIsNotNone(hides(rt.DEFAULT_EXCLUDES, policy), root)

    def test_the_fail2ban_database_is_the_one_file_read_by_name_not_its_directory(self) -> None:
        # Sabotage target: widen the entry to its directory and a neighbour's content goes unread.
        policy = probe.make_policy()
        self.assertEqual(probe.treatment("/var/lib/fail2ban/fail2ban.sqlite3", policy), "names")
        self.assertEqual(probe.treatment("/var/lib/fail2ban/other", policy), "full")
        widened = tuple(
            ("/var/lib/fail2ban", why)
            if path == "/var/lib/fail2ban/fail2ban.sqlite3"
            else (path, why)
            for path, why in probe.NAMES_ONLY_TREES
        )
        with mock.patch.object(probe, "NAMES_ONLY_TREES", widened):
            self.assertIsNotNone(hides(rt.DEFAULT_EXCLUDES, probe.make_policy()))

    def test_a_scenario_rule_can_exclude_a_generated_value(self) -> None:
        returned, control = (
            {"file:/etc/branchleft/secret": "a"},
            {"file:/etc/branchleft/secret": "b"},
        )
        rules = (("file:/etc/branchleft/secret", "generated once per container"),)
        self.assertEqual(rt.compare(returned, control, rules), [])
        self.assertEqual(len(rt.compare(returned, control, ())), 1)


# The names the shipped scenario hides on purpose, which a sentinel of the defaults also lists.
LISTED_PER_HOST = (
    ("file:/etc/hosts", "/etc/hosts"),
    ("file:/etc/hostname", "/etc/hostname"),
    ("file:/etc/resolv.conf", "/etc/resolv.conf"),
)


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
        self.assertTrue(done.recap)

    def test_output_with_no_recap_counts_nothing_and_says_so(self) -> None:
        done = rt.parse_apply("x", "boom", 2, 0.1)
        self.assertEqual(done.changed, 0)
        self.assertFalse(done.recap)


class FakeCommands:
    """Scripted answers for the commands the probe runs: (exit code, stdout) or an exception."""

    def __init__(self, table: Mapping[str, tuple[int, str] | Exception]) -> None:
        self.table = table

    def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        outcome = self.table[" ".join(argv[:2])]
        if isinstance(outcome, Exception):
            raise outcome
        return subprocess.CompletedProcess(argv, outcome[0], outcome[1], "the command's stderr")


def commands(**overrides: tuple[int, str] | Exception) -> FakeCommands:
    table: dict[str, tuple[int, str] | Exception] = {
        "systemctl list-unit-files": (0, OK_UNIT_FILES),
        "systemctl list-units": (0, OK_UNITS),
        "dpkg-query -W": (0, OK_DPKG),
    }
    names = {
        "files": "systemctl list-unit-files",
        "units": "systemctl list-units",
        "dpkg": "dpkg-query -W",
    }
    table.update({names[key]: value for key, value in overrides.items()})
    return FakeCommands(table)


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

    def test_the_commands_read_a_good_listing(self) -> None:
        with mock.patch.object(subprocess, "run", commands()):
            self.assertEqual(
                probe.units()["unit:ssh.service"],
                "enabled-state=enabled load=loaded active=active/running",
            )
            self.assertEqual(
                probe.packages(), {"package:acl:arm64": "2.3", "package:sudo:arm64": "1.9"}
            )

    def check_failed_systemctl(self) -> None:
        with mock.patch.object(subprocess, "run", commands(units=(1, ""))):
            refuses(
                self, probe.units, "a systemctl that exited 1 gave a unit list without run states"
            )

    def test_a_command_that_fails_times_out_or_is_missing_is_an_error(self) -> None:
        # Sabotage target: make run() return "" on a failure and the first check goes red.
        self.check_failed_systemctl()
        failures: tuple[tuple[str, tuple[int, str] | Exception], ...] = (
            ("files", (1, "")),
            ("files", subprocess.TimeoutExpired(["systemctl"], 1)),
            ("files", FileNotFoundError("systemctl")),
            ("dpkg", (2, "")),
            ("dpkg", FileNotFoundError("dpkg-query")),
        )
        for which, outcome in failures:
            with mock.patch.object(subprocess, "run", commands(**{which: outcome})):
                refuses(
                    self,
                    probe.units if which == "files" else probe.packages,
                    f"{which}: {outcome!r}",
                )

    def test_sabotage_a_run_that_returns_nothing_on_failure_is_red(self) -> None:
        def swallowing(argv: list[str]) -> str:
            done = subprocess.run(argv, capture_output=True, text=True, check=False)
            return done.stdout if done.returncode == 0 else ""

        with (
            mock.patch.object(probe, "run", swallowing),
            self.assertRaisesRegex(AssertionError, "fail-open: a systemctl that exited 1"),
        ):
            self.check_failed_systemctl()

    def check_empty_sections(self) -> None:
        for override, call in (
            ({"files": (0, "")}, probe.units),
            ({"dpkg": (0, "")}, probe.packages),
        ):
            with mock.patch.object(subprocess, "run", commands(**override)):
                refuses(self, call, f"an empty {call.__name__} section")
        empty = Path(tempfile.mkdtemp()) / "passwd"
        empty.write_text("", encoding="utf-8")
        refuses(self, lambda: probe.accounts(str(empty), "user"), "an empty accounts file")
        refuses(self, lambda: probe.accounts(str(empty) + "x", "user"), "a missing accounts file")
        refuses(self, lambda: probe.require({}, "files"), "an empty file listing")

    def test_an_empty_section_is_an_error_because_every_host_has_content(self) -> None:
        self.check_empty_sections()

    def test_sabotage_a_section_that_may_be_empty_is_red(self) -> None:
        with (
            mock.patch.object(probe, "require", lambda found, what: found),
            self.assertRaisesRegex(AssertionError, "fail-open: an empty"),
        ):
            self.check_empty_sections()

    def check_unparsable(self) -> None:
        with mock.patch.object(subprocess, "run", commands(files=(0, "ssh.service\n"))):
            refuses(self, probe.units, "a unit line with no state")
        with mock.patch.object(subprocess, "run", commands(units=(0, "ssh.service loaded\n"))):
            refuses(self, probe.units, "a unit line with no run state")
        with mock.patch.object(subprocess, "run", commands(dpkg=(0, "acl 2.3\n"))):
            refuses(self, probe.packages, "a package line with no architecture")
        bad = Path(tempfile.mkdtemp()) / "passwd"
        bad.write_text("root:x\n", encoding="utf-8")
        refuses(self, lambda: probe.accounts(str(bad), "user"), "an account line with two fields")

    def test_output_that_does_not_parse_is_an_error(self) -> None:
        self.check_unparsable()

    def test_sabotage_a_reader_that_skips_what_it_cannot_parse_is_red(self) -> None:
        def skipping(line: str, minimum: int, what: str) -> list[str]:
            parts = line.split()
            return parts + ["-"] * (minimum - len(parts))

        with (
            mock.patch.object(probe, "fields", skipping),
            self.assertRaisesRegex(AssertionError, "fail-open: a unit line with no state"),
        ):
            self.check_unparsable()

    def check_unreadable(self) -> None:
        root = Path(tempfile.mkdtemp())
        (root / "d").mkdir()
        (root / "d" / "f").write_text("x", encoding="utf-8")
        denied = PermissionError(13, "Permission denied", str(root / "d"))
        real_scandir = os.scandir

        def scandir(path: str | os.PathLike[str]) -> object:
            if str(path) == str(root / "d"):
                raise denied
            return real_scandir(path)

        with mock.patch.object(os, "scandir", scandir):
            refuses(self, lambda: probe.walk([str(root)]), "a directory that cannot be listed")
        with mock.patch.object(
            probe, "digest", side_effect=probe.CaptureError("cannot read a file")
        ):
            refuses(self, lambda: probe.walk([str(root)]), "a file that cannot be read")

    def test_a_directory_or_file_that_cannot_be_read_is_an_error(self) -> None:
        self.check_unreadable()

    def test_sabotage_a_walk_that_ignores_unreadable_directories_is_red(self) -> None:
        with (
            mock.patch.object(probe, "unreadable", lambda error: None),
            self.assertRaisesRegex(AssertionError, "fail-open: a directory that cannot be listed"),
        ):
            self.check_unreadable()

    def test_a_file_that_goes_while_it_is_read_is_skipped_not_an_error(self) -> None:
        root = Path(tempfile.mkdtemp())
        (root / "f").write_text("x", encoding="utf-8")
        with mock.patch.object(probe, "digest", side_effect=probe.VanishedError):
            self.assertNotIn(f"file:{root}/f", probe.walk([str(root)]))

    def test_main_prints_the_reason_and_no_state_when_the_capture_fails(self) -> None:
        err = io.StringIO()
        out = io.StringIO()
        # The file walk is stood in for: unpatched it hashes every file of the machine the test
        # runs on, which on a CI runner takes minutes and has nothing to do with the failure.
        with (
            mock.patch.object(
                probe, "walk", lambda roots, policy=None, keys=None: {"file:/x": "file"}
            ),
            mock.patch.object(probe, "rootfs_keys", lambda policy: {}),
            mock.patch.object(subprocess, "run", commands(files=(1, ""))),
            mock.patch.object(sys, "stderr", err),
            mock.patch.object(sys, "stdout", out),
        ):
            code = probe.main(["{}"])
        self.assertEqual(code, 3)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("capture failed", err.getvalue())

    def test_main_refuses_a_policy_argument_that_is_not_an_object(self) -> None:
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            self.assertEqual(probe.main(["[]"]), 3)
            self.assertEqual(probe.main(["{not json"]), 3)
            self.assertEqual(probe.main(['{"excluded_trees": ["relative"]}']), 3)
            self.assertEqual(probe.main(['{"mystery": []}']), 3)

    def test_the_policy_walk_excludes_reads_names_only_and_lists_directories_only(self) -> None:
        root = Path(tempfile.mkdtemp())
        for rel in ("skip/x", "names/x", "dirs/sub/x", "keep/__pycache__", "keep/y"):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("data", encoding="utf-8")
        (root / "keep" / "__pycache__").unlink()
        (root / "keep" / "__pycache__").mkdir()
        (root / "keep" / "__pycache__" / "m.pyc").write_text("c", encoding="utf-8")
        policy = probe.make_policy(
            {
                "excluded_trees": [f"{root}/skip"],
                "names_only_trees": [f"{root}/names"],
                "dirs_only_trees": [f"{root}/dirs"],
            }
        )
        found = probe.walk([str(root)], policy)
        self.assertIn(f"file:{root}/skip", found)  # the directory itself, not what is in it
        self.assertNotIn(f"file:{root}/skip/x", found)
        self.assertRegex(found[f"file:{root}/names/x"], r"^file 0\d+ \d+:\d+$")
        self.assertIn(f"file:{root}/dirs/sub", found)
        self.assertNotIn(f"file:{root}/dirs/sub/x", found)
        self.assertRegex(found[f"file:{root}/keep/y"], "sha256=")
        self.assertIn(f"file:{root}/keep/__pycache__", found)
        self.assertNotIn(f"file:{root}/keep/__pycache__/m.pyc", found)

    def test_every_listed_tree_is_valid_and_has_a_reason(self) -> None:
        for trees in (probe.EXCLUDED_TREES, probe.NAMES_ONLY_TREES, probe.DIRS_ONLY_TREES):
            for path, why in trees:
                self.assertTrue(probe.valid_tree(path), path)
                self.assertTrue(why.strip(), path)


class FakeEngine(rt.Engine):
    """An engine that starts nothing and returns scripted states."""

    def __init__(self, states: Sequence[rt.State]) -> None:
        super().__init__({}, "image@sha256:" + "0" * 64, "fake")
        self.states = list(states)
        # What the container reads before its first apply, given without a probe (read_prepared).
        self.prepared_state: rt.State = {}
        self.started: list[tuple[str, str | None]] = []
        self.committed: list[str] = []
        self.removed_images: list[str] = []
        self.events: list[str] = []

    def refuse_if_busy(self) -> None:
        return None

    def create_network(self) -> None:
        return None

    def remove_network(self) -> None:
        return None

    def start(self, name: str, image: str | None = None) -> None:
        self.started.append((name, image))
        self.events.append(f"start from {image or 'the pinned image'}")

    def commit(self, name: str, tag: str) -> None:
        self.committed.append(tag)
        self.events.append("commit")

    def remove_image(self, tag: str) -> None:
        self.removed_images.append(tag)

    def remove(self, name: str) -> None:
        return None

    def settle(self, name: str) -> None:
        self.events.append("settle")

    def quiesce(self, name: str, docker_mode: str = probe.MODE_AUTO) -> rt.Quiet:
        return rt.Quiet()

    def still_quiet(self, name: str, docker_mode: str, quiet: rt.Quiet) -> None:
        return None

    def resume(self, name: str, quiet: rt.Quiet) -> None:
        return None

    def probe(self, name: str, policy: Mapping[str, object]) -> rt.State:
        self.events.append("capture")
        return self.states.pop(0)

    def read_prepared(self, name: str, policy: Mapping[str, object]) -> rt.State:
        return dict(self.prepared_state)

    # What dpkg says the control holds of the packages asked about; None is a control that cannot
    # say, which leaves a leftover as it is.
    owned: frozenset[str] | None = None

    def package_files(self, name: str, packages: Sequence[str]) -> frozenset[str] | None:
        self.events.append(f"dpkg -L {' '.join(packages)}")
        return self.owned


class RealProbeEngine(FakeEngine):
    """A fake engine whose probe is the real one, so what `docker exec` does can be scripted."""

    probe = rt.Engine.probe


class ScriptedDocker(rt.Engine):
    """An engine whose docker answers are scripted, to read how it waits for systemd."""

    def __init__(self, answers: Sequence[tuple[int, str]]) -> None:
        super().__init__({}, "image@sha256:" + "0" * 64, "fake")
        self.answers = list(answers)
        self.asked: list[str] = []

    def docker(self, *argv: str, limit: int = 120) -> tuple[int, str]:
        self.asked.append(" ".join(argv))
        return self.answers.pop(0)


class SettleTest(unittest.TestCase):
    BUS_NOT_UP = (1, "Failed to connect to system scope bus via local transport")
    WAIT = "exec c systemctl is-system-running --wait"
    JOBS = "exec c systemctl list-jobs --no-pager --no-legend"

    def check_settle_waits_for_boot_and_for_queued_jobs(self) -> None:
        engine = ScriptedDocker(
            [
                self.BUS_NOT_UP,
                (1, "degraded"),
                (0, "41 ldconfig.service start running\n"),
                (1, "degraded"),
                (0, ""),
            ]
        )
        with mock.patch.object(time, "sleep", lambda seconds: None):
            engine.settle("c")
        if engine.asked != [self.WAIT, self.WAIT, self.JOBS, self.WAIT, self.JOBS]:
            self.fail(
                f"fail-open: settle returned before boot or a queued job finished: {engine.asked}"
            )

    def test_settle_waits_for_boot_and_for_queued_jobs(self) -> None:
        # Sabotage target: make `pending_jobs` return False and the job is not waited for.
        self.check_settle_waits_for_boot_and_for_queued_jobs()

    def test_sabotage_a_settle_that_ignores_queued_jobs_is_red(self) -> None:
        with (
            mock.patch.object(rt.Engine, "pending_jobs", lambda self, name: False),
            self.assertRaisesRegex(AssertionError, "fail-open: settle returned before"),
        ):
            self.check_settle_waits_for_boot_and_for_queued_jobs()

    def test_a_container_that_never_settles_is_refused_by_name(self) -> None:
        engine = ScriptedDocker([(1, "stopping")] * 5)
        with (
            mock.patch.object(time, "sleep", lambda seconds: None),
            mock.patch.object(rt, "READY_SECONDS", 0),
            self.assertRaisesRegex(rt.RoundTripError, "had not settled"),
        ):
            engine.settle("c")

    def test_a_job_list_that_cannot_be_read_counts_as_a_job_queued(self) -> None:
        self.assertTrue(ScriptedDocker([(1, "")]).pending_jobs("c"))
        self.assertFalse(ScriptedDocker([(0, "No jobs running.\n")]).pending_jobs("c"))


class FakeRunner(rt.Runner):
    """A runner whose playbook runs succeed without Ansible or git."""

    changed = 1
    skipped: list[str] = []  # noqa: RUF012

    def __init__(
        self,
        engine: rt.Engine,
        scenario: rt.Scenario,
        older: rt.Tree,
        newer: rt.Tree,
        work: Path,
        env: Mapping[str, str],
    ) -> None:
        super().__init__(engine, scenario, older, newer, work, env)
        self.steps: list[str] = []

    def play(self, step: str, tree: rt.Tree, playbook: Path) -> rt.Apply:
        self.steps.append(step)
        tasks = ["alpha : write the thing"] if step == "newer" and self.changed else []
        return rt.Apply(step, 0.0, 0, ok=1, changed=self.changed, changed_tasks=tasks)

    def skipped_role_changes(self) -> list[str]:
        return list(self.skipped)


def make_runner(
    engine: FakeEngine,
    runner: type[FakeRunner] = FakeRunner,
    scenario: rt.Scenario | None = None,
) -> FakeRunner:
    work = Path(tempfile.mkdtemp())
    trees = []
    for name in ("older", "newer"):
        root = work / name
        tree_with_playbook(root)
        trees.append(rt.Tree(name * 4, root))
    scenario = scenario or rt.Scenario(
        "demo", {"beta": "needs a kernel"}, {}, Path("demo.prepare.yml"), {}, ()
    )
    return runner(engine, scenario, trees[0], trees[1], work, {})


class RunTest(unittest.TestCase):
    def run_with(
        self, states: Sequence[rt.State], runner: type[FakeRunner] = FakeRunner
    ) -> rt.Result:
        return make_runner(FakeEngine(states), runner).run()

    def test_a_return_that_restores_everything_is_clean_and_says_what_it_exercised(self) -> None:
        base = complete_state()
        result = self.run_with([base, {**base, "file:/etc/new": "x"}, base, base])
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.captures_compared, 4)
        self.assertEqual(result.newer_changed_state, 1)
        self.assertEqual(result.newer_changed_tasks, ["alpha : write the thing"])
        self.assertEqual(result.roles_applied, ["alpha", "gamma"])
        self.assertEqual(result.stand_in_play, "demo.prepare.yml")
        text = rt.render(result)
        self.assertIn("result: clean", text)
        self.assertEqual(
            text.splitlines()[0], "playbook demo (container): olderold -> newernew -> olderold"
        )
        self.assertNotIn("host demo", text)
        self.assertIn("captures compared: 4 of 4", text)
        self.assertIn("roles applied: alpha, gamma", text)
        self.assertIn("roles skipped: beta", text)
        self.assertIn("not proven (skipped role) beta: needs a kernel", text)
        self.assertIn("stand-in play (not proven, see the file): demo.prepare.yml", text)
        self.assertIn("changed by the newer release: alpha : write the thing", text)
        self.assertIn("capture leaves out, excluded tree /proc:", text)
        self.assertIn("capture leaves out, directories only /var/log:", text)
        self.assertIn("state excluded by rule file:/etc/machine-id:", text)
        self.assertIn("not proven (container cannot): firewall rules", text)
        data = json.loads(rt.result_json(result))
        self.assertEqual(data["verdict"], "clean")
        self.assertEqual(data["subject"], "playbook-in-container")
        self.assertEqual(data["host"], "demo")
        self.assertEqual(data["stand_in_play"], "demo.prepare.yml")
        self.assertEqual(data["roles_applied"], ["alpha", "gamma"])
        self.assertEqual(data["roles_skipped"], {"beta": "needs a kernel"})
        self.assertEqual(data["newer_changed_tasks"], ["alpha : write the thing"])
        self.assertIn(
            {"treatment": "excluded tree", "what": "/proc"},
            [{k: v for k, v in item.items() if k != "reason"} for item in data["capture_scope"]],
        )

    def test_a_newer_release_that_changed_nothing_is_not_counted_as_proof(self) -> None:
        base = complete_state()

        class Quiet(FakeRunner):
            changed = 0

        result = self.run_with([base, base, base, base], Quiet)
        self.assertEqual(result.verdict, "clean (newer release changed nothing on this host)")
        self.assertEqual(result.exit_code, 0)
        self.assertIn(
            "result: clean (newer release changed nothing on this host)", rt.render(result)
        )
        self.assertEqual(
            json.loads(rt.result_json(result))["verdict"],
            "clean (newer release changed nothing on this host)",
        )

    def test_a_unit_the_newer_commit_adds_and_the_older_does_not_remove_is_named(self) -> None:
        base = complete_state()
        added = {"unit:new.service": "enabled", "file:/etc/systemd/system/new.service": "f"}
        result = self.run_with([base, {**base, **added}, {**base, **added}, base])
        self.assertEqual(result.verdict, "leftover")
        self.assertEqual(result.exit_code, 1)
        text = rt.render(result)
        self.assertIn("left behind: unit:new.service = enabled", text)
        self.assertIn("left behind: file:/etc/systemd/system/new.service = f", text)
        self.assertEqual(json.loads(rt.result_json(result))["verdict"], "leftover")

    def check_bad_captures_are_not_clean(self) -> None:
        good = complete_state()
        no_units = {k: v for k, v in good.items() if not k.startswith("unit:")}
        no_anchor = {k: v for k, v in good.items() if k != "file:/etc/passwd"}
        for what, bad in (
            ("an empty capture", {}),
            ("a capture with no units", no_units),
            ("a capture without /etc/passwd", no_anchor),
        ):
            result = self.run_with([bad, bad, bad, bad])
            self.assertEqual(result.verdict, "not proven", f"{what} read as {result.verdict}")
            self.assertEqual(result.exit_code, 3, what)
            self.assertIn("not proven: ", rt.render(result), what)

    def test_a_capture_that_is_empty_or_partial_is_refused_and_never_clean(self) -> None:
        self.check_bad_captures_are_not_clean()
        result = self.run_with([{}, {}, {}, {}])
        self.assertIn("the capture is empty", result.reason)
        self.assertEqual(result.captures_compared, 0)

    def test_sabotage_a_run_that_accepts_any_capture_is_red(self) -> None:
        with (
            mock.patch.object(rt, "check_complete", lambda state: state),
            mock.patch.object(rt, "check_docker_layer", lambda state, expected: state),
            self.assertRaisesRegex(AssertionError, "an empty capture read as clean"),
        ):
            self.check_bad_captures_are_not_clean()

    def test_a_failed_capture_stops_the_run_and_names_why(self) -> None:
        class Failing(FakeEngine):
            def probe(self, name: str, policy: Mapping[str, object]) -> rt.State:
                raise rt.CaptureError(
                    "the probe in x exited 3: capture failed: dpkg-query exited 2"
                )

        runner = make_runner(Failing([]))
        result = runner.run()
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("dpkg-query exited 2", result.reason)
        self.assertEqual(result.exit_code, 3)
        self.assertIn("not proven: the probe in x exited 3", rt.render(result))

    def test_a_probe_that_crashes_is_not_proven_whatever_the_crash(self) -> None:
        for error in (
            json.JSONDecodeError("Expecting value", "", 0),
            subprocess.TimeoutExpired(["docker"], 600),
            OSError("docker is gone"),
            RuntimeError("anything"),
        ):
            engine = RealProbeEngine([])
            with mock.patch.object(subprocess, "run", side_effect=error):
                result = make_runner(engine).run()
            self.assertEqual(result.verdict, "not proven", repr(error))
            self.assertEqual(result.exit_code, 3, repr(error))
            self.assertEqual(result.captures_compared, 0, repr(error))
            self.assertIn(engine.removed_images[0], {"hostrt-fake-prepared"})

    def check_probe_outputs_are_refused(self, engine: FakeEngine) -> None:
        def answer(code: int, out: bytes) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(["docker"], code, out, b"stderr tail")

        scenario = rt.load_scenario("micros1")
        for done in (
            answer(0, b""),
            answer(0, b"not json"),
            answer(0, b"[]"),
            answer(0, b'{"file:/x": 1}'),
            answer(0, b"{}"),
            answer(3, b""),
        ):
            with mock.patch.object(subprocess, "run", return_value=done):
                refuses(
                    self,
                    lambda: rt.capture(engine, "c", scenario),
                    f"probe output {done.stdout!r} exit {done.returncode}",
                )

    def test_what_the_probe_prints_is_checked_before_it_is_believed(self) -> None:
        self.check_probe_outputs_are_refused(RealProbeEngine([]))

    def test_sabotage_a_probe_that_trusts_its_output_is_red(self) -> None:
        class Trusting(FakeEngine):
            def probe(self, name: str, policy: Mapping[str, object]) -> rt.State:
                done = subprocess.run(["docker"], capture_output=True, check=False)
                try:
                    loaded = json.loads(done.stdout)
                except ValueError:
                    return {}
                return (
                    {str(k): str(v) for k, v in loaded.items()} if isinstance(loaded, dict) else {}
                )

        with (
            mock.patch.object(rt, "check_complete", lambda state: state),
            mock.patch.object(rt, "check_docker_layer", lambda state, expected: state),
            self.assertRaisesRegex(AssertionError, "fail-open: probe output"),
        ):
            self.check_probe_outputs_are_refused(Trusting([]))

    def test_a_result_with_fewer_than_four_captures_is_never_clean(self) -> None:
        result = rt.Result("demo", "a", "b", captures_compared=3)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("3 of 4", result.reason)
        self.assertEqual(
            rt.Result("demo", "a", "b", captures_compared=4).verdict.startswith("clean"), True
        )

    def test_sabotage_a_verdict_that_ignores_the_capture_count_is_red(self) -> None:
        with (
            mock.patch.object(rt.Result, "reason", property(lambda self: self.not_proven)),
            self.assertRaises(AssertionError),
        ):
            self.test_a_result_with_fewer_than_four_captures_is_never_clean()

    def check_skipped_role_change_is_not_proven(self) -> None:
        engine = FakeEngine([complete_state()] * 4)

        class Real(FakeRunner):
            def skipped_role_changes(self) -> list[str]:
                return rt.Runner.skipped_role_changes(self)

        reached = [skipped_reach.Reached("beta", "hetzner/x/stack/f", "a link")]
        with mock.patch.object(skipped_reach, "skipped_reach", return_value=reached):
            result = make_runner(engine, Real).run()
        self.assertEqual(result.verdict, "not proven", "a skipped role's change read as clean")
        self.assertEqual(result.reason, "release changes skipped role beta via hetzner/x/stack/f")
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(
            engine.started, [], "containers were started for a pair that cannot be proven"
        )
        self.assertIn(
            "not proven: release changes skipped role beta via hetzner/x/stack/f", rt.render(result)
        )

    def test_a_pair_that_changes_a_skipped_role_is_not_proven(self) -> None:
        self.check_skipped_role_change_is_not_proven()

    def test_both_sides_start_from_the_prepared_snapshot_and_only_one_container_prepares(
        self,
    ) -> None:
        base = complete_state()
        engine = FakeEngine([base, {**base, "file:/etc/new": "x"}, base, base])
        runner = make_runner(engine)
        result = runner.run()
        self.assertEqual(result.verdict, "clean")
        snapshot = "hostrt-fake-prepared"
        self.assertEqual(
            engine.started,
            [("hostrt-fake", None), ("hostrt-fake", snapshot), ("hostrt-fake", snapshot)],
            "a side of the comparison booted from the raw image, so its first-boot units differ",
        )
        self.assertEqual(engine.committed, [snapshot])
        self.assertEqual(
            runner.steps,
            ["prepare", "older", "newer", "older again", "control older"],
        )
        self.assertEqual(
            engine.events[:5],
            [
                "start from the pinned image",
                "commit",
                f"start from {snapshot}",
                "settle",
                "capture",
            ],
        )
        self.assertEqual(engine.removed_images, [snapshot])

    def test_every_capture_waits_for_the_container_to_settle_first(self) -> None:
        base = complete_state()
        engine = FakeEngine([base, base, base, base])
        make_runner(engine).run()
        captures = [i for i, event in enumerate(engine.events) if event == "capture"]
        self.assertEqual(len(captures), 4)
        for index in captures:
            self.assertEqual(engine.events[index - 1], "settle", "a capture was read unsettled")

    def test_sabotage_a_capture_that_does_not_settle_first_is_red(self) -> None:
        def unsettled(
            engine: rt.Engine,
            container: str,
            scenario: rt.Scenario,
            names: rt.ContainerNames | None = None,
        ) -> rt.State:
            return rt.check_complete(engine.probe(container, rt.probe_policy(scenario)))

        with (
            mock.patch.object(rt, "capture", unsettled),
            self.assertRaisesRegex(AssertionError, "a capture was read unsettled"),
        ):
            self.test_every_capture_waits_for_the_container_to_settle_first()

    def test_an_apply_that_prints_no_recap_is_not_proven_not_a_change_of_nothing(self) -> None:
        class NoRecap(FakeRunner):
            def play(self, step: str, tree: rt.Tree, playbook: Path) -> rt.Apply:
                done = super().play(step, tree, playbook)
                done.recap = step == "prepare"
                return done

        base = complete_state()
        result = self.run_with([base, base, base, base], NoRecap)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("printed no play recap", result.reason)

    def test_the_snapshot_is_removed_when_the_run_fails(self) -> None:
        engine = RealProbeEngine([])
        with mock.patch.object(subprocess, "run", side_effect=OSError("gone")):
            make_runner(engine).run()
        self.assertEqual(engine.removed_images, ["hostrt-fake-prepared"])


class StoppedRunner(FakeRunner):
    """The interrupted case: the newer apply is killed at its stop point, with these handlers
    pending. `pending` None is a run that never reached the stop point and ended by itself."""

    interrupt = rt.INTERRUPT_NOTIFY
    pending: list[str] | None = ["restart the thing"]  # noqa: RUF012
    # The newer apply's exit status; None is the kill the callback makes at the stop point.
    exit_code: int | None = None

    def play(self, step: str, tree: rt.Tree, playbook: Path) -> rt.Apply:
        if step != "newer":
            return super().play(step, tree, playbook)
        self.steps.append(step)
        killed = self.pending is not None
        status = self.exit_code
        if status is None:
            status = -signal.SIGKILL if killed else 0
        return rt.Apply(
            step,
            0.0,
            status,
            changed=1,
            changed_tasks=["alpha : write the thing"],
            recap=False,
            stopped_pending=self.pending,
        )


class InterruptTest(unittest.TestCase):
    def run_stopped(self, states: Sequence[rt.State], runner: type[FakeRunner]) -> rt.Result:
        return make_runner(FakeEngine(states), runner).run()

    def test_a_return_from_a_stopped_newer_release_is_compared_with_the_clean_older(self) -> None:
        base = complete_state()
        result = self.run_stopped([base, {**base, "file:/etc/new": "x"}, base, base], StoppedRunner)
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.interrupt, "notify")
        self.assertEqual(result.interrupt_pending, ["restart the thing"])
        self.assertEqual(result.captures_compared, 4)
        text = rt.render(result)
        self.assertIn(
            "interrupted (notify) after a changed task, before handlers: "
            "pending, not run: restart the thing",
            text,
        )
        data = json.loads(rt.result_json(result))
        self.assertEqual(data["interrupt"], "notify")
        self.assertEqual(data["interrupt_pending"], ["restart the thing"])
        self.assertIn("stopped part way", result.unit_refusal)

    def test_a_newer_release_that_never_reaches_its_stop_point_is_not_proven(self) -> None:
        class Finished(StoppedRunner):
            pending = None

        base = complete_state()
        result = self.run_stopped([base, base, base, base], Finished)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("did not reach the stop point", result.reason)
        self.assertEqual(result.exit_code, 3)

    def test_an_apply_that_ends_without_the_kill_is_not_stopped(self) -> None:
        # Pending handlers in the marker are not enough: only a run the callback killed is stopped.
        class Ended(StoppedRunner):
            exit_code = 0

        base = complete_state()
        result = self.run_stopped([base, base, base, base], Ended)
        self.assertEqual(result.verdict, "not proven")
        self.assertIn("did not reach the stop point", result.reason)
        self.assertEqual(result.exit_code, 3)

    def test_a_notifying_task_that_changed_nothing_does_not_stop_the_run(self) -> None:
        # The target already holds the new content, so the notifying copy changes nothing: the
        # callback must let the run finish, write no marker and run no handler.
        ansible = shutil.which("ansible-playbook") or str(
            Path(sys.executable).parent / "ansible-playbook"
        )
        if not Path(ansible).exists():
            self.skipTest("ansible-playbook is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "conf"
            target.write_text("new\n", encoding="utf-8")
            handler_out = root / "handler-ran"
            playbook = root / "play.yml"
            playbook.write_text(
                "- hosts: localhost\n"
                "  gather_facts: false\n"
                "  connection: local\n"
                "  tasks:\n"
                "    - name: write the config\n"
                "      ansible.builtin.copy:\n"
                '        content: "new\\n"\n'
                f"        dest: {target}\n"
                "      notify: restart the thing\n"
                "  handlers:\n"
                "    - name: restart the thing\n"
                "      ansible.builtin.copy:\n"
                '        content: "restarted\\n"\n'
                f"        dest: {handler_out}\n",
                encoding="utf-8",
            )
            marker = root / "interrupt.json"
            env = {**os.environ, **rt.interrupt_callback_env(marker)}
            env["ANSIBLE_CALLBACK_PLUGINS"] = str(rt.CALLBACK_DIR)
            env["ANSIBLE_LOCALHOST_WARNING"] = "False"
            env["ANSIBLE_INTERPRETER_PYTHON"] = sys.executable
            code, out = rt.sh([ansible, "-i", "localhost,", str(playbook)], root, env, 120)
            self.assertEqual(code, 0, out[-400:])
            self.assertIsNone(rt.read_pending(marker))
            self.assertFalse(marker.exists(), "a run that changed nothing wrote a stop marker")
            self.assertFalse(handler_out.exists())

    def test_the_pending_handlers_are_read_only_from_a_marker_that_says_them(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "interrupt.json"
            self.assertIsNone(rt.read_pending(marker))
            marker.write_text(json.dumps({"pending": ["restart the thing"]}), encoding="utf-8")
            self.assertEqual(rt.read_pending(marker), ["restart the thing"])
            for bad in ("not json", json.dumps({"pending": []}), json.dumps({"pending": [1]})):
                marker.write_text(bad, encoding="utf-8")
                self.assertIsNone(rt.read_pending(marker), bad)

    def test_a_changed_file_with_a_pending_restart_is_seen_at_the_stop_point(self) -> None:
        # A small local play, not a container: a task changes a file and notifies a handler, and
        # the stop is taken after that task. The file holds the new content, the handler did not
        # run, and the marker names the handler. It needs the tool's Ansible on the PATH.
        ansible = shutil.which("ansible-playbook") or str(
            Path(sys.executable).parent / "ansible-playbook"
        )
        if not Path(ansible).exists():
            self.skipTest("ansible-playbook is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "conf"
            handler_out = root / "handler-ran"
            playbook = root / "play.yml"
            playbook.write_text(
                "- hosts: localhost\n"
                "  gather_facts: false\n"
                "  connection: local\n"
                "  tasks:\n"
                "    - name: write the config\n"
                "      ansible.builtin.copy:\n"
                '        content: "new\\n"\n'
                f"        dest: {target}\n"
                "      notify: restart the thing\n"
                "    - name: after the notifying task\n"
                "      ansible.builtin.debug:\n"
                "        msg: later\n"
                "  handlers:\n"
                "    - name: restart the thing\n"
                "      ansible.builtin.copy:\n"
                '        content: "restarted\\n"\n'
                f"        dest: {handler_out}\n",
                encoding="utf-8",
            )
            marker = root / "interrupt.json"
            env = {**os.environ, **rt.interrupt_callback_env(marker)}
            env["ANSIBLE_CALLBACK_PLUGINS"] = str(rt.CALLBACK_DIR)
            env["ANSIBLE_LOCALHOST_WARNING"] = "False"
            env["ANSIBLE_INTERPRETER_PYTHON"] = sys.executable
            code, out = rt.sh([ansible, "-i", "localhost,", str(playbook)], root, env, 120)
            self.assertEqual(code, -signal.SIGKILL, out[-400:])
            self.assertEqual(target.read_text(encoding="utf-8"), "new\n")
            self.assertFalse(handler_out.exists(), "the handler ran after the stop")
            self.assertEqual(rt.read_pending(marker), ["restart the thing"])
            self.assertNotIn("TASK [after the notifying task]", out)

    def test_the_same_play_without_the_stop_runs_its_handler(self) -> None:
        ansible = shutil.which("ansible-playbook") or str(
            Path(sys.executable).parent / "ansible-playbook"
        )
        if not Path(ansible).exists():
            self.skipTest("ansible-playbook is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            playbook = root / "play.yml"
            handler_out = root / "handler-ran"
            playbook.write_text(
                "- hosts: localhost\n"
                "  gather_facts: false\n"
                "  connection: local\n"
                "  tasks:\n"
                "    - name: write the config\n"
                "      ansible.builtin.copy:\n"
                '        content: "new\\n"\n'
                f"        dest: {root / 'conf'}\n"
                "      notify: restart the thing\n"
                "  handlers:\n"
                "    - name: restart the thing\n"
                "      ansible.builtin.copy:\n"
                '        content: "restarted\\n"\n'
                f"        dest: {handler_out}\n",
                encoding="utf-8",
            )
            env = {**os.environ, "ANSIBLE_CALLBACK_PLUGINS": str(rt.CALLBACK_DIR)}
            env["ANSIBLE_LOCALHOST_WARNING"] = "False"
            env["ANSIBLE_INTERPRETER_PYTHON"] = sys.executable
            code, _ = rt.sh([ansible, "-i", "localhost,", str(playbook)], root, env, 120)
            self.assertEqual(code, 0)
            self.assertTrue(handler_out.exists(), "without the stop the handler must run")


class MainTest(unittest.TestCase):
    ARGV = ("--host", "micros1", "--older", "abcdef1", "--newer", "abcdef2")

    def call(
        self, value: rt.Result | None = None, error: BaseException | None = None
    ) -> tuple[int | str, str]:
        def fake_round_trip(*args: object, **kwargs: object) -> rt.Result:
            if error is not None:
                raise error
            if value is None:
                raise AssertionError("no result scripted")
            return value

        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(rt, "round_trip", fake_round_trip):
            try:
                code: int | str = rt.main(self.ARGV, {})
            except Exception as raised:  # noqa: BLE001
                code = f"raised {type(raised).__name__}"
        return code, out.getvalue()

    def result(self, **fields: object) -> rt.Result:
        result = rt.Result("micros1", "a" * 40, "b" * 40, captures_compared=4)
        for key, value in fields.items():
            setattr(result, key, value)
        return result

    def test_exit_codes_clean_leftover_not_proven_and_refused(self) -> None:
        clean = self.result(newer_changed_tasks=["t"])
        left = self.result(
            differences=[rt.Difference("unit:x", "enabled", None)], newer_changed_tasks=["t"]
        )
        stopped = self.result(not_proven="release changes skipped role egress_nat")
        self.assertEqual(self.call(clean)[0], 0)
        self.assertEqual(self.call(left)[0], 1)
        code, out = self.call(stopped)
        self.assertEqual(code, 3)
        self.assertIn("not proven: release changes skipped role egress_nat", out)
        code, out = self.call(error=rt.RoundTripError("docker is not answering"))
        self.assertEqual(code, 2)
        self.assertIn("refused: docker is not answering", out)

    def check_a_crash_exits_not_proven(self) -> None:
        for error in (
            json.JSONDecodeError("Expecting value", "", 0),
            subprocess.TimeoutExpired(["docker"], 600),
            OSError("gone"),
        ):
            code, out = self.call(error=error)
            self.assertEqual(code, 3, f"{type(error).__name__} exited as {code}, not as not proven")
            self.assertIn("not proven: unexpected ", out)
            self.assertNotIn("result: clean", out)

    def test_a_crash_that_escapes_the_run_exits_with_the_not_proven_code(self) -> None:
        self.check_a_crash_exits_not_proven()

    def test_sabotage_a_main_that_lets_a_crash_through_is_red(self) -> None:
        with (
            mock.patch.object(rt, "guarded", lambda call: call()),
            self.assertRaisesRegex(
                AssertionError, "JSONDecodeError exited as raised JSONDecodeError"
            ),
        ):
            self.check_a_crash_exits_not_proven()

    def test_a_remote_engine_is_refused(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            code = rt.main(list(self.ARGV), {"DOCKER_HOST": "tcp://elsewhere:2375"})
        self.assertEqual(code, 2)
        self.assertIn("not a local socket", out.getvalue())

    def test_a_commit_that_is_not_an_id_is_refused_and_leaves_no_work_directory(self) -> None:
        work = Path(tempfile.mkdtemp())
        out = io.StringIO()
        with (
            redirect_stdout(out),
            mock.patch.object(tempfile, "mkdtemp", return_value=str(work)),
        ):
            code = rt.main(["--host", "micros1", "--older", "main", "--newer", "abcdef2"], {})
        self.assertEqual(code, 2)
        self.assertIn("not a commit id", out.getvalue())
        self.assertFalse(work.exists(), "the work directory outlived the refusal")

    def test_out_gets_a_result_json_that_carries_the_verdict(self) -> None:
        directory = Path(tempfile.mkdtemp())
        out = io.StringIO()
        stopped = self.result(not_proven="the capture is empty", captures_compared=0)
        with redirect_stdout(out), mock.patch.object(rt, "round_trip", return_value=stopped):
            code = rt.main([*self.ARGV, "--out", str(directory)], {})
        self.assertEqual(code, 3)
        data = json.loads((directory / "result.json").read_text(encoding="utf-8"))
        self.assertEqual((data["verdict"], data["reason"]), ("not proven", "the capture is empty"))


class RuntimeFilesTest(unittest.TestCase):
    """The round trip's volume and rootfs listings: a file the container writes at runtime may
    differ in content, its rootfs may be named by what the container is, and a real leftover is
    still seen in both."""

    ID_A = "a" * 64
    ID_B = "b" * 64
    ID_C = "c" * 64

    def tree(self, files: Mapping[str, str]) -> Path:
        root = Path(tempfile.mkdtemp())
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        return root

    def volume(self, runtime: str, leftover: bool = False) -> tuple[str, probe.Policy]:
        files = {"caddy/instance.uuid": runtime, "caddy/Caddyfile": "site"}
        if leftover:
            files["caddy/leftover.conf"] = "a real leftover"
        root = self.tree(files)
        policy = probe.make_policy({"names_only_trees": [f"{root}/caddy/instance.uuid"]})
        return str(root), policy

    def test_a_runtime_file_that_differs_in_content_is_green_without_a_leftover(self) -> None:
        one, one_policy = self.volume("id-one")
        two, two_policy = self.volume("id-two")
        self.assertEqual(
            probe.volume_listing(one, one_policy), probe.volume_listing(two, two_policy)
        )

    def test_a_real_leftover_in_a_volume_is_red_even_with_the_runtime_rule(self) -> None:
        one, one_policy = self.volume("id-one")
        two, two_policy = self.volume("id-two", leftover=True)
        self.assertNotEqual(
            probe.volume_listing(one, one_policy), probe.volume_listing(two, two_policy)
        )

    def test_a_names_only_file_is_named_and_its_bytes_are_not_read(self) -> None:
        root, policy = self.volume("id-one")
        line = probe.volume_line(f"{root}/caddy/instance.uuid", policy)
        self.assertIsNotNone(line)
        assert line is not None
        self.assertRegex(line[0], r"^file 0\d+ \d+:\d+$")
        self.assertEqual(line[1], 0)

    def test_an_excluded_file_is_left_out_and_a_sibling_database_is_not(self) -> None:
        root = self.tree({"volumes/metadata.db": "one", "volumes/other.db": "one"})
        policy = probe.make_policy({"excluded_trees": [f"{root}/volumes/metadata.db"]})
        found = probe.walk([str(root)], policy)
        self.assertNotIn(f"file:{root}/volumes/metadata.db", found)
        self.assertIn(f"file:{root}/volumes/other.db", found)

    def rootfs(self, container: str, extra: str = "") -> Path:
        files = {f"var/lib/docker/rootfs/overlayfs/{container}/usr/share/zoneinfo/UTC": "utc"}
        if extra:
            files[f"var/lib/docker/rootfs/overlayfs/{container}/{extra}"] = "leftover"
        return self.tree(files)

    def snapshot(self, root: Path, keys: Mapping[str, str] | None) -> dict[str, str]:
        found = probe.walk([str(root)], None, keys)
        return {key.replace(str(root), "ROOT"): value for key, value in found.items()}

    def test_a_rootfs_is_named_by_its_container_so_a_new_id_is_green(self) -> None:
        control = self.rootfs(self.ID_A)
        returned = self.rootfs(self.ID_B)
        self.assertEqual(
            self.snapshot(control, {self.ID_A: "edge-crowdsec-1"}),
            self.snapshot(returned, {self.ID_B: "edge-crowdsec-1"}),
        )
        self.assertTrue(
            any(
                key.startswith("file:ROOT/var/lib/docker/rootfs/overlayfs/edge-crowdsec-1/")
                for key in self.snapshot(control, {self.ID_A: "edge-crowdsec-1"})
            )
        )

    def test_a_real_leftover_in_a_rootfs_is_red(self) -> None:
        control = self.rootfs(self.ID_A)
        returned = self.rootfs(self.ID_B, extra="etc/leftover.conf")
        self.assertNotEqual(
            self.snapshot(control, {self.ID_A: "edge-crowdsec-1"}),
            self.snapshot(returned, {self.ID_B: "edge-crowdsec-1"}),
        )

    def test_a_rootfs_of_an_id_no_container_has_stays_by_id_and_is_red(self) -> None:
        control = self.rootfs(self.ID_A)
        returned = self.rootfs(self.ID_C)
        # The returned host's container is not one the capture knows, so its id stays in the key.
        self.assertNotEqual(
            self.snapshot(control, {self.ID_A: "edge-crowdsec-1"}),
            self.snapshot(returned, {}),
        )
        self.assertTrue(
            any(f"/overlayfs/{self.ID_C}/" in key for key in self.snapshot(returned, {}))
        )

    def test_two_paths_that_compare_as_one_key_refuse_the_capture(self) -> None:
        root = self.tree(
            {
                f"var/lib/docker/rootfs/overlayfs/{self.ID_A}/x": "one",
                f"var/lib/docker/rootfs/overlayfs/{self.ID_B}/x": "two",
            }
        )
        with self.assertRaisesRegex(probe.CaptureError, "compared as"):
            probe.walk([str(root)], None, {self.ID_A: "same", self.ID_B: "same"})


class ContainerNamedPathsTest(unittest.TestCase):
    """A container's state directory and containerd task are named by its id, which is random per
    container; the compared key names them by the container, as the rootfs is."""

    ID_A = "a" * 64
    ID_B = "b" * 64

    def tree(self, files: Mapping[str, str]) -> Path:
        root = Path(tempfile.mkdtemp())
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        return root

    def world(self, container: str, extra: str = "") -> Path:
        files = {
            f"var/lib/docker/containers/{container}/config.v2.json": "config",
            f"var/lib/containerd/io.containerd.runtime.v2.task/moby/{container}/init.pid": "1",
        }
        if extra:
            files[f"var/lib/containerd/io.containerd.runtime.v2.task/moby/{container}/{extra}"] = (
                "x"
            )
        return self.tree(files)

    def snapshot(self, root: Path, keys: Mapping[str, str]) -> dict[str, str]:
        found = probe.walk([str(root)], None, keys)
        return {key.replace(str(root), "ROOT"): value for key, value in found.items()}

    def test_a_new_container_id_under_the_same_name_is_green(self) -> None:
        control = self.world(self.ID_A)
        returned = self.world(self.ID_B)
        self.assertEqual(
            self.snapshot(control, {self.ID_A: "edge-caddy-1"}),
            self.snapshot(returned, {self.ID_B: "edge-caddy-1"}),
        )
        self.assertTrue(
            any(
                "/docker/containers/edge-caddy-1/" in k
                for k in self.snapshot(control, {self.ID_A: "edge-caddy-1"})
            )
        )

    def test_a_real_leftover_under_the_named_task_is_red(self) -> None:
        control = self.world(self.ID_A)
        returned = self.world(self.ID_B, extra="leftover.conf")
        self.assertNotEqual(
            self.snapshot(control, {self.ID_A: "edge-caddy-1"}),
            self.snapshot(returned, {self.ID_B: "edge-caddy-1"}),
        )

    def test_an_id_no_container_has_stays_by_id_and_is_red(self) -> None:
        control = self.world(self.ID_A)
        returned = self.world(self.ID_B)
        self.assertNotEqual(
            self.snapshot(control, {self.ID_A: "edge-caddy-1"}),
            self.snapshot(returned, {}),
        )

    def test_a_names_only_per_container_hosts_file_is_named_and_its_bytes_are_not_read(
        self,
    ) -> None:
        def hosts(container: str, text: str) -> Path:
            return self.tree({f"var/lib/docker/containers/{container}/hosts": text})

        def walk_named(root: Path, container: str) -> dict[str, str]:
            policy = probe.make_policy(
                {
                    "names_only_trees": [
                        f"{root}/var/lib/docker/containers/edge-crowdsec-1/hosts",
                    ]
                }
            )
            return probe.walk([str(root)], policy, {container: "edge-crowdsec-1"})

        control = hosts(self.ID_A, "10.20.1.210 one")
        returned = hosts(self.ID_B, "10.20.1.211 two")
        found_a = walk_named(control, self.ID_A)
        found_b = walk_named(returned, self.ID_B)
        named_a = [v for k, v in found_a.items() if k.endswith("/edge-crowdsec-1/hosts")]
        named_b = [v for k, v in found_b.items() if k.endswith("/edge-crowdsec-1/hosts")]
        self.assertEqual(1, len(named_a))
        self.assertEqual(named_a, named_b)


class SecretEnvTest(unittest.TestCase):
    """A variable the policy names as a host's own secret counts by name; every other value
    still counts, so a real change in a container's environment is red."""

    def record(self, env: list[str]) -> dict[str, object]:
        return {
            "Config": {
                "Cmd": ["run"],
                "Entrypoint": None,
                "Env": env,
                "User": "",
                "WorkingDir": "/",
            },
            "HostConfig": {
                "Binds": None,
                "PortBindings": {},
                "NetworkMode": "bridge",
                "Privileged": False,
                "CapAdd": None,
                "CapDrop": None,
            },
            "Mounts": [],
        }

    def test_a_different_generated_key_is_green_when_named_as_a_secret(self) -> None:
        one = self.record(["CROWDSEC_BOUNCER_KEY=aaa", "ACME_EMAIL=ops@example.org"])
        two = self.record(["CROWDSEC_BOUNCER_KEY=bbb", "ACME_EMAIL=ops@example.org"])
        self.assertEqual(
            probe.container_config(one, {}, {}, ["CROWDSEC_BOUNCER_KEY"]),
            probe.container_config(two, {}, {}, ["CROWDSEC_BOUNCER_KEY"]),
        )

    def test_a_different_value_that_is_not_a_secret_is_red(self) -> None:
        one = self.record(["CROWDSEC_BOUNCER_KEY=aaa", "ACME_EMAIL=ops@example.org"])
        two = self.record(["CROWDSEC_BOUNCER_KEY=bbb", "ACME_EMAIL=other@example.org"])
        self.assertNotEqual(
            probe.container_config(one, {}, {}, ["CROWDSEC_BOUNCER_KEY"]),
            probe.container_config(two, {}, {}, ["CROWDSEC_BOUNCER_KEY"]),
        )

    def test_a_secret_that_goes_missing_is_red(self) -> None:
        one = self.record(["CROWDSEC_BOUNCER_KEY=aaa"])
        two = self.record([])
        self.assertNotEqual(
            probe.container_config(one, {}, {}, ["CROWDSEC_BOUNCER_KEY"]),
            probe.container_config(two, {}, {}, ["CROWDSEC_BOUNCER_KEY"]),
        )

    def test_a_secret_name_that_is_not_a_variable_name_refuses_the_policy(self) -> None:
        with self.assertRaisesRegex(probe.CaptureError, "secret_env"):
            probe.make_policy({"secret_env": ["NOT A NAME"]})


if __name__ == "__main__":
    unittest.main()
