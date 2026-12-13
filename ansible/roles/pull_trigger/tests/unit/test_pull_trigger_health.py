"""Unit tests for the health report of pull_trigger: asked after a good apply, and logged only.

The cases run the whole program on real repositories and real signatures (the helpers of
``test_pull_trigger``), with a small stand-in for the gate committed in the fixture repository. The
stand-in writes a mark each time it runs, so a test can see whether the gate ran at all, and it
prints the answer the test asks for. The answer is written to the log and must change nothing else:
the exit status and the one summary line of standard output are what they are without a gate.
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import cast

import pull_trigger as trigger
import test_pull_trigger as base
from test_pull_trigger import (
    Remote,
    Run,
    Scene,
    SshKey,
    fake_ansible,
    make_ssh_key,
    playbook_text,
    valid_config_data,
)

PLAY = "ansible/playbooks/host.yml"
GATE = "ansible/tools/health_gate.py"
MANIFEST = "ansible/tools/health/host.json"
STEP_WORD = "MIGRATEWORD"
STEPS = [{"id": "migrate", "tag": "control_plane_db_migrate", "word": STEP_WORD}]
ROLE = Path(__file__).resolve().parents[2]


def gate_text(mark: Path, word: str, count: int, code: int, extra: str = "") -> str:
    """Return a stand-in gate: it records that it ran, and where, then prints the answer."""
    return (
        f"#!{sys.executable}\n"
        "import os, sys, time\n"
        f"with open({str(mark)!r}, 'a', encoding='utf-8') as handle:\n"
        "    handle.write(__file__ + ' isolated=' + str(sys.flags.isolated) + '\\n')\n"
        f"{extra}"
        f"print('health={word} count={count}')\n"
        f"sys.exit({code})\n"
    )


class HealthReportTests(unittest.TestCase):
    """The whole program with a stand-in gate in the checkout of each commit."""

    keys: dict[str, SshKey]
    remote: Remote
    commits: dict[str, str]
    root: Path
    mark: Path
    pid_file: Path

    @classmethod
    def setUpClass(cls) -> None:
        """Make the key and a linear history, each commit adding one kind of gate."""
        cls.root = Path(tempfile.mkdtemp(prefix="pt-health-"))
        keys_dir = cls.root / "keys"
        keys_dir.mkdir()
        cls.keys = {"a": make_ssh_key(keys_dir, "signer-a")}
        cls.mark = cls.root / "gate-marks.txt"
        cls.pid_file = cls.root / "hang.pid"
        cls.remote = Remote.create(cls.root)
        a = cls.keys["a"]
        hang = (
            f"open({str(cls.pid_file)!r}, 'w', encoding='utf-8').write(str(os.getpid()))\n"
            "time.sleep(120)\n"
        )
        steps: list[tuple[str, dict[str, str | None]]] = [
            ("base", {PLAY: playbook_text("base")}),
            (
                "green",
                {
                    PLAY: playbook_text("green"),
                    GATE: gate_text(cls.mark, "green", 0, 0),
                    MANIFEST: "{}\n",
                },
            ),
            (
                "red",
                {
                    PLAY: playbook_text("red"),
                    GATE: gate_text(cls.mark, "red", 2, 30),
                    MANIFEST: "{}\n",
                },
            ),
            (
                "known",
                {
                    PLAY: playbook_text("known"),
                    GATE: gate_text(cls.mark, "known-red", 1, 10),
                    MANIFEST: "{}\n",
                },
            ),
            (
                "hang",
                {
                    PLAY: playbook_text("hang"),
                    GATE: gate_text(cls.mark, "green", 0, 0, hang),
                    MANIFEST: "{}\n",
                },
            ),
            (
                "crash",
                {
                    PLAY: playbook_text("crash"),
                    # Says green but exits 30: word and status disagree, so it is not believed.
                    GATE: gate_text(cls.mark, "green", 0, 30),
                    MANIFEST: "{}\n",
                },
            ),
            (
                "garbage",
                {
                    PLAY: playbook_text("garbage"),
                    GATE: f"#!{sys.executable}\nprint('not an answer')\n",
                    MANIFEST: "{}\n",
                },
            ),
            (
                "nolist",
                {
                    PLAY: playbook_text("nolist"),
                    GATE: gate_text(cls.mark, "green", 0, 0),
                    # The parent commit holds the list; this commit removes it.
                    MANIFEST: None,
                },
            ),
        ]
        cls.commits = {}
        parent: str | None = None
        for name, files in steps:
            cls.commits[name] = cls.remote.commit(files, name, parent, a)
            parent = cls.commits[name]
        cls.remote.set_ref("main", parent or "")

    def setUp(self) -> None:
        """Clear the marks of the previous test."""
        self.mark.unlink(missing_ok=True)
        self.pid_file.unlink(missing_ok=True)

    def scene(self, *, health: bool = True, **changes: object) -> Scene:
        """Make a host for one test: asking for the health report, or with no health key at all."""
        if health:
            changes["health_report"] = True
        return base.EndToEndTests.make_scene(cast(base.EndToEndTests, self), **changes)

    def request(self, scene: Scene, commit: str, mode: str = "apply") -> Run:
        """Call the program as the forced command does, and fail if anything reached standard output.

        The summary line is the program's one line on standard output; anything else written to
        standard output, by the health report or by any other code, is a failure of this test.
        """
        helper = cast(base.EndToEndTests, self)
        stray = io.StringIO()
        with contextlib.redirect_stdout(stray):
            result = base.EndToEndTests.request(helper, scene, commit, mode)
        self.assertEqual("", stray.getvalue(), "standard output held more than the summary")
        return result

    def log_lines(self, scene: Scene) -> list[str]:
        """Return the lines of the host's log."""
        path = scene.logs / "pull-trigger.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def health_lines(self, scene: Scene) -> list[str]:
        """Return the log lines the health report wrote."""
        return [line for line in self.log_lines(scene) if line.startswith("health-report=")]

    def ran(self) -> list[str]:
        """Return the marks the gate left, one per run."""
        return self.mark.read_text(encoding="utf-8").splitlines() if self.mark.exists() else []

    def test_a_green_gate_is_written_down_and_changes_no_exit_status_or_summary(self) -> None:
        scene = self.scene()
        green = self.request(scene, self.commits["green"])
        self.assertEqual(10, green.code, green.summary + green.errors)
        self.assertFalse("health" in green.summary)
        self.assertEqual(
            [f"health-report=green count=0 commit={self.commits['green']}"],
            self.health_lines(scene),
        )
        plain = self.scene(health=False)
        without = self.request(plain, self.commits["green"])
        self.assertEqual(without.code, green.code)
        self.assertEqual(
            without.summary.replace(self.commits["green"], "C"),
            green.summary.replace(self.commits["green"], "C"),
        )

    def test_a_red_gate_changes_neither_the_exit_status_nor_the_summary_line(self) -> None:
        scene = self.scene()
        result = self.request(scene, self.commits["red"])
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertFalse("health" in result.summary)
        self.assertEqual(
            [f"health-report=red count=2 commit={self.commits['red']}"],
            self.health_lines(scene),
        )
        # The rollback floor and the checkout are where a good apply leaves them.
        self.assertEqual(
            f"{self.commits['red']}\n",
            (scene.state / "last-applied").read_text(encoding="utf-8"),
        )

    def test_a_known_red_gate_is_written_as_known_red(self) -> None:
        scene = self.scene()
        result = self.request(scene, self.commits["known"])
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual(
            [f"health-report=known-red count=1 commit={self.commits['known']}"],
            self.health_lines(scene),
        )

    def test_a_gate_that_hangs_is_killed_at_its_limit_and_written_as_none(self) -> None:
        scene = self.scene(health_timeout_seconds=2)
        started = time.monotonic()
        result = self.request(scene, self.commits["hang"])
        self.assertLess(time.monotonic() - started, 60)
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual(
            [f"health-report=none count=0 commit={self.commits['hang']} reason=timeout"],
            self.health_lines(scene),
        )
        # The gate's own process is gone: a hung gate is not left running beside the next request.
        pid = int(self.pid_file.read_text(encoding="utf-8"))
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_a_gate_whose_word_and_status_disagree_is_not_believed(self) -> None:
        scene = self.scene()
        result = self.request(scene, self.commits["crash"])
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual(
            [f"health-report=none count=0 commit={self.commits['crash']} reason=crash"],
            self.health_lines(scene),
        )

    def test_an_answer_that_is_not_the_gates_shape_is_none_unreadable(self) -> None:
        scene = self.scene()
        result = self.request(scene, self.commits["garbage"])
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual(
            [f"health-report=none count=0 commit={self.commits['garbage']} reason=unreadable"],
            self.health_lines(scene),
        )

    def test_a_commit_with_a_gate_and_no_list_for_the_host_is_none_no_list(self) -> None:
        scene = self.scene()
        result = self.request(scene, self.commits["nolist"])
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual(
            [f"health-report=none count=0 commit={self.commits['nolist']} reason=no-list"],
            self.health_lines(scene),
        )
        self.assertEqual([], self.ran())

    def test_an_older_commit_with_no_gate_applies_as_before_and_says_none(self) -> None:
        scene = self.scene()
        result = self.request(scene, self.commits["base"])
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual(
            [f"health-report=none count=0 commit={self.commits['base']} reason=no-gate"],
            self.health_lines(scene),
        )

    def test_the_gate_is_run_from_the_checkout_it_applied_with_the_isolated_interpreter(
        self,
    ) -> None:
        scene = self.scene()
        self.assertEqual(10, self.request(scene, self.commits["green"]).code)
        marks = self.ran()
        self.assertEqual(1, len(marks))
        self.assertIn(" isolated=1", marks[0])
        path = Path(marks[0].split(" isolated=")[0])
        # <state>/work/<commit>.<suffix>/ansible/tools/health_gate.py: the checkout just applied.
        self.assertEqual("health_gate.py", path.name)
        self.assertEqual(["tools", "ansible"], [p.name for p in path.parents][:2])
        self.assertEqual(scene.state / "work", path.parents[3])

    def test_a_check_never_asks_the_gate(self) -> None:
        scene = self.scene()
        self.request(scene, self.commits["green"], mode="check")
        self.assertEqual([], self.ran())
        self.assertEqual([], self.health_lines(scene))

    def test_a_step_never_asks_the_gate(self) -> None:
        scene = self.scene(steps=STEPS)
        result = self.request(scene, f"{self.commits['green']} migrate {STEP_WORD}", mode="step")
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual([], self.ran())
        self.assertEqual([], self.health_lines(scene))

    def test_a_failed_playbook_never_asks_the_gate(self) -> None:
        helper = Path(tempfile.mkdtemp(prefix="pt-health-fail-", dir="/tmp"))  # noqa: S108
        self.addCleanup(shutil.rmtree, helper, ignore_errors=True)
        scene = self.scene(ansible_playbook=str(fake_ansible(helper, code=1)))
        result = self.request(scene, self.commits["green"])
        self.assertEqual(30, result.code, result.summary + result.errors)
        self.assertEqual([], self.ran())
        self.assertEqual([], self.health_lines(scene))

    def test_the_default_leaves_the_host_as_it_was_with_no_gate_run_and_no_line(self) -> None:
        scene = self.scene(health=False)
        result = self.request(scene, self.commits["green"])
        self.assertEqual(10, result.code, result.summary + result.errors)
        self.assertEqual([], self.ran())
        self.assertEqual([], self.health_lines(scene))

    def test_the_off_configuration_holds_no_health_key(self) -> None:
        scene = self.scene(health=False)
        data = json.loads(Path(scene.config_path).read_text(encoding="utf-8"))
        self.assertNotIn("health_report", data)
        self.assertNotIn("health_timeout_seconds", data)

    def test_the_role_defaults_to_off_and_offers_only_off_or_report(self) -> None:
        # Read as text: the quoted 'off' is a string in YAML, where a bare off is a boolean.
        defaults = (ROLE / "defaults" / "main.yml").read_text(encoding="utf-8")
        self.assertIn("\npull_trigger_health: 'off'\n", defaults)
        specs = (ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8")
        option = specs[specs.index("      pull_trigger_health:") :].split(
            "\n      pull_trigger_steps:"
        )[0]
        self.assertIn("choices: ['off', 'report']", option)
        self.assertIn("default: 'off'", option)
        self.assertFalse(trigger.Config.__dataclass_fields__["health_report"].default)

    def test_a_non_boolean_health_flag_is_a_configuration_error(self) -> None:
        with self.assertRaises(trigger.ConfigError):
            trigger.parse_config(
                trigger_config_text(health_report="yes"),
            )


def trigger_config_text(**changes: object) -> str:
    """Return a valid configuration text with the given changes."""
    return json.dumps(valid_config_data(**changes))


class GateAnswerTests(unittest.TestCase):
    """The answer the log holds, from the gate's status and its one line."""

    def test_the_answer_is_believed_only_when_its_word_and_status_agree(self) -> None:
        cases = {
            (0, b"health=green count=0\n"): ("green", 0),
            (30, b"health=red count=3\n"): ("red", 3),
            (10, b"health=known-red count=1\n"): ("known-red", 1),
            (0, b"health=red count=3\n"): ("none", "crash"),
            (0, b"health=green count=0"): ("none", "unreadable"),
            (0, b"health=green count=0\nextra\n"): ("none", "unreadable"),
            (0, b"health=amber count=0\n"): ("none", "unreadable"),
            (0, b"\xff\n"): ("none", "unreadable"),
        }
        for (status, output), expected in cases.items():
            answer = trigger.read_health_answer(status, output)
            self.assertEqual(expected[0], answer.word, output)
            if answer.word == "none":
                self.assertEqual(expected[1], answer.reason, output)
            else:
                self.assertEqual(expected[1], answer.count, output)

    def test_the_line_names_the_commit_and_no_other_value(self) -> None:
        commit = "0" * 40
        self.assertEqual(
            f"health-report=red count=2 commit={commit}",
            trigger.HealthAnswer("red", 2).line(commit),
        )
        self.assertEqual(
            f"health-report=none count=0 commit={commit} reason=timeout",
            trigger.none_answer("timeout").line(commit),
        )

    def test_a_gate_missing_from_the_checkout_is_no_gate_and_runs_nothing(self) -> None:
        empty = Path(tempfile.mkdtemp(prefix="pt-health-empty-", dir="/tmp"))  # noqa: S108
        self.addCleanup(shutil.rmtree, empty, ignore_errors=True)
        answer = trigger.run_health_gate(empty, PLAY, "0" * 40, empty / "h", 5)
        self.assertEqual(trigger.none_answer("no-gate"), answer)


if __name__ == "__main__":
    unittest.main()
