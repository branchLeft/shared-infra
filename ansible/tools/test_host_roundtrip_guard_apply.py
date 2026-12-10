# ruff: noqa: TRY003, DOC501
"""Failed-apply class with the real ansible-playbook, callback and `Runner.play`; loopback only."""

from __future__ import annotations

import http.server
import json
import os
import shlex
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_guard as guard
from test_host_roundtrip import FakeEngine, FakeRunner, make_runner
from test_host_roundtrip_canary import demo_scenario

Task = dict[str, object]
RATE = "toomanyrequests: You have reached your pull rate limit"
STATUSES = {"/503": 503, "/429": 429, "/404": 404, "/200": 200}
REFUSED = "download refused by the server"
SHADOW = (
    "from ansible.plugins.callback import CallbackBase\n"
    "class CallbackModule(CallbackBase):\n"
    "    CALLBACK_VERSION = 2.0\n"
    "    CALLBACK_TYPE = 'notification'\n"
    "    CALLBACK_NAME = 'roundtrip_failures'\n"
    "    def v2_runner_on_failed(self, result, ignore_errors=False):\n"
    "        pass\n"
)


class RealRunner(FakeRunner):
    play = rt.Runner.play


class Answers(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(STATUSES.get(self.path, 200))
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class ApplyTest(unittest.TestCase):
    server: http.server.HTTPServer
    base: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), Answers)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.runner = make_runner(FakeEngine([]), RealRunner, demo_scenario())
        self.addCleanup(shutil.rmtree, self.runner.work, ignore_errors=True)
        work = self.runner.work
        self.runner.env = rt.ansible_env(dict(os.environ), work, Path(sys.executable).parent)
        host = {"ansible_connection": "local", "ansible_python_interpreter": sys.executable}
        inventory = json.dumps({"all": {"hosts": {"demo": host}}})
        self.runner.inventory.write_text(inventory, encoding="utf-8")
        self.dest = str(work / "downloaded")

    def write(self, tasks: list[Task]) -> Path:
        play = [{"hosts": "all", "gather_facts": False, "tasks": tasks}]
        playbook = self.runner.work / "case.yml"
        playbook.write_text(json.dumps(play), encoding="utf-8")
        return playbook

    def play(self, *tasks: Task) -> rt.Apply:
        return self.runner.play("older", self.runner.older, self.write(list(tasks)))

    def get_url(self, path: str, **keys: object) -> Task:
        args = {"url": f"{self.base}{path}", "dest": self.dest, "timeout": 5}
        return {"name": "fetch a file", "ansible.builtin.get_url": args, **keys}

    def command(self, stderr: str, **keys: object) -> Task:
        argv = ["sh", "-c", f"echo {shlex.quote(stderr)} >&2; exit 1"]
        return {"name": "a role pulls an image", "ansible.builtin.command": {"argv": argv}, **keys}

    def says(self, module: str, text: str) -> Task:
        return {"name": "say it", f"ansible.builtin.{module}": {"msg": text}}

    def read(self, done: rt.Apply) -> tuple[int, int, str]:
        return done.returncode, done.failed, done.infrastructure

    def test_a_download_the_server_refused_for_now_is_the_runners(self) -> None:
        for path in ("/503", "/429"):
            self.assertEqual(self.read(self.play(self.get_url(path))), (2, 1, REFUSED), path)

    def test_a_download_that_is_not_there_is_the_playbooks(self) -> None:
        self.assertEqual(self.read(self.play(self.get_url("/404"))), (2, 1, ""))

    def test_a_download_that_works_is_no_failure(self) -> None:
        self.assertEqual(self.read(self.play(self.get_url("/200"))), (0, 0, ""))

    def test_the_same_status_from_a_module_that_checks_a_service_is_the_playbooks(self) -> None:
        check: Task = {
            "name": "check the role's service",
            "ansible.builtin.uri": {"url": self.base + "/503"},
        }
        self.assertEqual(self.read(self.play(check)), (2, 1, ""))

    def test_the_same_words_in_a_role_s_own_message_are_the_playbooks(self) -> None:
        for module in ("fail", "debug"):
            done = self.play(self.says(module, RATE), self.says("fail", RATE))
            self.assertEqual(self.read(done), (2, 1, ""), module)

    def test_a_role_that_runs_docker_pull_itself_is_read_by_what_the_client_printed(self) -> None:
        # The decision: the registry's rate-limit reply is the runner's wherever it came from, and
        # every mistake of the role's own (no such image, no login) is the role's.
        self.assertEqual(self.read(self.play(self.command(RATE))), (2, 1, "registry reply"))
        for said in ("manifest unknown", "pull access denied", "i/o timeout", "no such host"):
            self.assertEqual(self.read(self.play(self.command(said))), (2, 1, ""), said)

    def test_a_task_that_hides_its_output_has_no_text_to_be_read_from(self) -> None:
        done = self.play(self.command(RATE, no_log=True))
        self.assertEqual(self.read(done), (2, 1, ""))

    def test_a_loop_is_the_runners_only_if_every_failed_item_is(self) -> None:
        shell = {"ansible.builtin.shell": 'echo "{{ item }}" >&2; exit 1', "name": "pull two"}
        both = self.play({**shell, "loop": [RATE, RATE]})
        self.assertEqual(self.read(both), (2, 1, "registry reply"))
        mixed = self.play({**shell, "loop": [RATE, "manifest unknown"]})
        self.assertEqual(self.read(mixed), (2, 1, ""))

    def test_a_rescued_failure_or_a_missing_record_makes_it_the_playbooks(self) -> None:
        block: Task = {"name": "a block", "block": [self.get_url("/503")]}
        handled = self.play(
            {**block, "rescue": [self.says("debug", "handled")]}, self.says("fail", "no")
        )
        self.assertEqual((handled.rescued, handled.failed, handled.infrastructure), (1, 1, ""))
        failing = self.play({**block, "rescue": [self.says("fail", "no")]})
        self.assertEqual(failing.infrastructure, "")

    def test_an_ignored_failure_is_not_a_record_and_the_fatal_one_is_read_alone(self) -> None:
        ignored = self.get_url("/503", ignore_errors=True)
        self.assertEqual(self.read(self.play(ignored, self.says("fail", "no"))), (2, 1, ""))
        ignored_pull = self.command("manifest unknown", ignore_errors=True)
        self.assertEqual(self.read(self.play(ignored_pull, self.get_url("/503"))), (2, 1, REFUSED))

    def test_a_task_that_fails_before_it_runs_a_module_is_the_playbooks(self) -> None:
        args = {"url": "{{ nothing_defines_this }}", "dest": self.dest}
        self.assertEqual(self.read(self.play({"ansible.builtin.get_url": args})), (2, 1, ""))

    def record(self, content: str = "") -> Path:
        path = self.runner.work / "failures-01.jsonl"
        path.write_text(content, encoding="utf-8")
        return path

    def test_a_record_left_by_a_killed_run_is_gone_before_the_play_starts(self) -> None:
        stale = self.record('{"action": "get_url", "hidden": false}\n')
        absent: Task = {"command": {"argv": ["test", "!", "-e", str(stale)]}}
        self.assertEqual(self.read(self.play(absent)), (0, 0, ""))

    def test_the_record_is_removed_after_it_is_read_even_when_the_play_failed(self) -> None:
        done = self.play(self.get_url("/503"))
        self.assertEqual(done.infrastructure, REFUSED)
        self.assertEqual(list(self.runner.work.glob("failures-*.jsonl")), [])

    def test_the_record_is_removed_when_the_run_itself_breaks(self) -> None:
        written = self.runner.work / "failures-01.jsonl"

        def killed(*args: object, **kwargs: object) -> tuple[int, str]:
            written.write_text("a record the callback wrote\n", encoding="utf-8")
            raise OSError("killed")

        with mock.patch.object(rt, "sh", killed), self.assertRaises(OSError):
            self.play(self.get_url("/200"))
        self.assertFalse(written.exists())

    def test_only_the_tools_own_file_in_its_own_work_directory_is_removed(self) -> None:
        work = self.runner.work
        other = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, other, ignore_errors=True)
        target = work / "precious.log"
        target.write_text("keep", encoding="utf-8")
        link = work / "failures-02.jsonl"
        link.symlink_to(target)
        directory = work / "failures-03.jsonl"
        directory.mkdir()
        elsewhere = other / "failures-01.jsonl"
        elsewhere.write_text("keep", encoding="utf-8")
        for path in (target, link, directory, elsewhere):
            self.assertFalse(guard.remove_record(path, work), path.name)
        self.assertTrue(target.exists() and link.is_symlink() and directory.is_dir())
        self.assertTrue(elsewhere.exists())
        self.assertFalse(guard.remove_record(work / "failures-01.jsonl", work), "absent is fine")
        own = self.record("x\n")
        self.assertTrue(guard.remove_record(own, work))
        self.assertFalse(own.exists())

    def test_the_callback_prints_nothing_and_records_no_task_name(self) -> None:
        with mock.patch.object(guard, "remove_record", return_value=False):
            self.play(self.get_url("/503"))
        (log,) = self.runner.work.glob("01-older.log")
        self.assertNotIn("roundtrip_failures", log.read_text(encoding="utf-8"))
        (record,) = self.runner.work.glob("failures-*.jsonl")
        text = record.read_text(encoding="utf-8")
        data = json.loads(text)
        keys = {"action", "hidden", "items", "msg", "stderr", "status_code", "rc"}
        self.assertEqual((set(data), data["status_code"]), (keys, 503))
        self.assertNotIn("fetch a file", text)

    def test_a_plugin_beside_the_playbook_that_shadows_the_callback_reads_as_the_playbooks(
        self,
    ) -> None:
        # Ansible searches `callback_plugins` beside the playbook first, so a tree can shadow the
        # callback. Not a boundary (the tree's code runs on the runner anyway); it must fail closed.
        beside = self.runner.work / "callback_plugins"
        beside.mkdir()
        (beside / "roundtrip_failures.py").write_text(SHADOW, encoding="utf-8")
        self.assertEqual(self.read(self.play(self.get_url("/503"))), (2, 1, ""))

    def test_the_failed_run_stops_as_the_runners_trouble_through_apply(self) -> None:
        playbook = self.write([self.get_url("/503")])
        with (
            mock.patch.object(self.runner, "playbook", lambda tree: playbook),
            self.assertRaises(rt.InfrastructureError) as caught,
        ):
            self.runner.apply("older", self.runner.older)
        self.assertEqual(caught.exception.kind, REFUSED)
        self.assertTrue(str(caught.exception).startswith(f"{REFUSED}: older failed"))
        self.assertIn(caught.exception.kind, guard.KINDS)


if __name__ == "__main__":
    unittest.main()
