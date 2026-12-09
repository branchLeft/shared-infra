# ruff: noqa: TRY003, DOC501, S104
"""Tests of the failed-apply class with the real ansible-playbook, the real callback and the real
`Runner.play`: the module of the failing task is read as Ansible ran it, not guessed from text.

The play runs on this machine's own loopback (a local connection, an inventory of one made here and
a web server on 127.0.0.1 that answers with the status a path names). No container, no host and no
network beyond the loopback. A missing ansible-playbook fails the suite: it is installed with the
tool's requirements in every job that runs these tests.
"""

from __future__ import annotations

import http.server
import json
import os
import shlex
import shutil
import sys
import textwrap
import threading
import unittest
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_guard as guard
from test_host_roundtrip import FakeEngine, FakeRunner, make_runner
from test_host_roundtrip_canary import demo_scenario

RATE = "toomanyrequests: You have reached your pull rate limit"
STATUSES = {"/503": 503, "/429": 429, "/404": 404, "/200": 200}


class RealRunner(FakeRunner):
    """A runner whose playbook runs are the real ones: ansible-playbook and the callback."""

    play = rt.Runner.play


class Answers(http.server.BaseHTTPRequestHandler):
    """Answers every GET with the status its path names, and says nothing in the test's output."""

    def do_GET(self) -> None:
        status = STATUSES.get(self.path, 200)
        self.send_response(status)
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
        self.runner.inventory.write_text(
            json.dumps({"all": {"hosts": {"demo": host}}}), encoding="utf-8"
        )
        self.dest = work / "downloaded"

    def play(self, tasks: str) -> rt.Apply:
        text = (
            "---\n- hosts: all\n  gather_facts: false\n  tasks:\n"
            + textwrap.indent(textwrap.dedent(tasks).strip(), "    ")
            + "\n"
        )
        playbook = self.runner.work / "case.yml"
        playbook.write_text(text, encoding="utf-8")
        return self.runner.play("older", self.runner.older, playbook)

    def get_url(self, path: str, extra: str = "") -> str:
        return f"""
            - name: fetch a file
              ansible.builtin.get_url:
                url: {self.base}{path}
                dest: {self.dest}
                timeout: 5
              {extra}
            """

    def test_a_download_the_server_refused_for_now_is_the_runners(self) -> None:
        for path in ("/503", "/429"):
            done = self.play(self.get_url(path))
            self.assertEqual((done.returncode, done.failed), (2, 1), path)
            self.assertEqual(done.infrastructure, "download refused by the server", path)

    def test_a_download_that_is_not_there_is_the_playbooks(self) -> None:
        done = self.play(self.get_url("/404"))
        self.assertEqual((done.returncode, done.failed, done.infrastructure), (2, 1, ""))

    def test_a_download_that_works_is_no_failure(self) -> None:
        done = self.play(self.get_url("/200"))
        self.assertEqual((done.returncode, done.infrastructure), (0, ""))

    def test_the_same_status_from_a_module_that_checks_a_service_is_the_playbooks(self) -> None:
        done = self.play(
            f"""
            - name: check the role's own service
              ansible.builtin.uri:
                url: {self.base}/503
              """
        )
        self.assertEqual((done.returncode, done.failed, done.infrastructure), (2, 1, ""))

    def test_the_same_words_in_a_role_s_own_message_are_the_playbooks(self) -> None:
        for module in ("fail", "debug"):
            tasks = f"""
                - name: say it
                  ansible.builtin.{module}:
                    msg: "{RATE}"
                - name: then stop
                  ansible.builtin.fail:
                    msg: "{RATE}"
                """
            done = self.play(tasks)
            self.assertEqual((done.returncode, done.infrastructure), (2, ""), module)

    def command(self, stderr: str, extra: str = "") -> str:
        argv = ["sh", "-c", f"echo {shlex.quote(stderr)} >&2; exit 1"]
        return f"""
            - name: a role that pulls an image itself
              ansible.builtin.command: {json.dumps({"argv": argv})}
              {extra}
            """

    def test_a_role_that_runs_docker_pull_itself_is_read_by_what_the_client_printed(self) -> None:
        # The decision: the registry's rate-limit reply is the runner's wherever it came from, and
        # every mistake of the role's own (no such image, no login) is the role's.
        self.assertEqual(self.play(self.command(RATE)).infrastructure, "registry reply")
        for said in ("manifest unknown", "pull access denied", "i/o timeout", "no such host"):
            done = self.play(self.command(said))
            self.assertEqual((done.returncode, done.failed, done.infrastructure), (2, 1, ""), said)

    def test_a_task_that_hides_its_output_has_no_text_to_be_read_from(self) -> None:
        done = self.play(self.command(RATE, "no_log: true"))
        self.assertEqual((done.returncode, done.failed, done.infrastructure), (2, 1, ""))

    def test_a_loop_is_the_runners_only_if_every_failed_item_is(self) -> None:
        both_say = json.dumps(f'echo "{RATE}" >&2; exit 1')
        both = self.play(
            f"""
            - name: pull two
              ansible.builtin.shell: {both_say}
              loop: [one, two]
              """
        )
        self.assertEqual((both.failed, both.infrastructure), (1, "registry reply"))
        one_says = json.dumps('echo "{{ item }}" >&2; exit 1')
        mixed = self.play(
            f"""
            - name: pull two
              ansible.builtin.shell: {one_says}
              loop: ["{RATE}", "manifest unknown"]
              """
        )
        self.assertEqual((mixed.failed, mixed.infrastructure), (1, ""))

    def test_a_rescued_failure_or_a_missing_record_makes_it_the_playbooks(self) -> None:
        rescued = self.play(
            f"""
            - name: a block
              block:
                - ansible.builtin.get_url:
                    url: {self.base}/503
                    dest: {self.dest}
              rescue:
                - name: handled
                  ansible.builtin.debug:
                    msg: handled
            - name: then it fails for its own reasons
              ansible.builtin.fail:
                msg: no
            """
        )
        self.assertEqual((rescued.rescued, rescued.failed, rescued.infrastructure), (1, 1, ""))
        failing_rescue = self.play(
            f"""
            - name: a block
              block:
                - ansible.builtin.get_url:
                    url: {self.base}/503
                    dest: {self.dest}
              rescue:
                - name: the rescue fails
                  ansible.builtin.fail:
                    msg: no
            """
        )
        self.assertEqual(failing_rescue.infrastructure, "")

    def test_an_ignored_failure_is_not_a_record_and_the_fatal_one_is_read_alone(self) -> None:
        fatal_is_the_playbooks = self.play(
            self.get_url("/503", "ignore_errors: true")
            + """
            - name: then it fails for its own reasons
              ansible.builtin.fail:
                msg: no
            """
        )
        self.assertEqual(
            (fatal_is_the_playbooks.failed, fatal_is_the_playbooks.infrastructure), (1, "")
        )
        fatal_is_the_runners = self.play(
            self.command("manifest unknown", "ignore_errors: true") + self.get_url("/503")
        )
        self.assertEqual(
            (fatal_is_the_runners.failed, fatal_is_the_runners.infrastructure),
            (1, "download refused by the server"),
        )

    def test_a_task_that_fails_before_it_runs_a_module_is_the_playbooks(self) -> None:
        done = self.play(
            """
            - name: an undefined variable
              ansible.builtin.get_url:
                url: "{{ nothing_defines_this }}"
                dest: /tmp/x
            """
        )
        self.assertEqual((done.returncode, done.infrastructure), (2, ""))

    def test_the_callback_prints_nothing_and_records_no_task_name(self) -> None:
        self.play(self.get_url("/503"))
        (log,) = (self.runner.work).glob("01-older.log")
        self.assertNotIn("roundtrip_failures", log.read_text(encoding="utf-8"))
        (record,) = (self.runner.work).glob("failures-*.jsonl")
        data = json.loads(record.read_text(encoding="utf-8"))
        self.assertEqual(
            set(data), {"action", "hidden", "items", "msg", "stderr", "status_code", "rc"}
        )
        self.assertNotIn("fetch a file", record.read_text(encoding="utf-8"))
        self.assertEqual(data["status_code"], 503)

    def test_a_plugin_beside_the_playbook_that_shadows_the_callback_reads_as_the_playbooks(
        self,
    ) -> None:
        # Ansible searches `callback_plugins` beside the playbook before the configured path, so a
        # tree can shadow the tool's callback. That is not a boundary (the tree's code runs on the
        # runner anyway); it is only required to fail closed: no record is the playbook's.
        beside = self.runner.work / "callback_plugins"
        beside.mkdir()
        (beside / "roundtrip_failures.py").write_text(
            "from ansible.plugins.callback import CallbackBase\n"
            "class CallbackModule(CallbackBase):\n"
            "    CALLBACK_VERSION = 2.0\n"
            "    CALLBACK_TYPE = 'notification'\n"
            "    CALLBACK_NAME = 'roundtrip_failures'\n"
            "    def v2_runner_on_failed(self, result, ignore_errors=False):\n"
            "        pass\n",
            encoding="utf-8",
        )
        done = self.play(self.get_url("/503"))
        self.assertEqual((done.returncode, done.failed, done.infrastructure), (2, 1, ""))

    def test_the_failed_run_stops_as_the_runners_trouble_through_apply(self) -> None:
        playbook = self.runner.work / "case.yml"
        playbook.write_text(
            "---\n- hosts: all\n  gather_facts: false\n  tasks:\n"
            "    - ansible.builtin.get_url:\n"
            f"        url: {self.base}/503\n        dest: {self.dest}\n",
            encoding="utf-8",
        )
        with (
            mock.patch.object(self.runner, "playbook", lambda tree: playbook),
            self.assertRaises(rt.InfrastructureError) as caught,
        ):
            self.runner.apply("older", self.runner.older)
        self.assertEqual(caught.exception.kind, "download refused by the server")
        self.assertTrue(
            str(caught.exception).startswith("download refused by the server: older failed")
        )
        self.assertEqual(guard.KINDS.count(caught.exception.kind), 1)


if __name__ == "__main__":
    unittest.main()
