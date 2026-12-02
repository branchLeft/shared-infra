"""Tests for the read-only host look: the check table, the program and the workflow's end.

The controls: an input outside the lists is refused, and a command that writes is refused. Each is
shown to fail by sabotage: `SabotageTests` runs the same refusal cases against a stand-in whose
guard is removed, and the case then goes through (the red), and against the real guard, where it is
refused (the green).
"""

from __future__ import annotations

import io
import json
import re
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

import host_look as look
import host_look_client as client
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "host-look.yml"

SECRET_WORD = "hunter2-correct-horse"  # noqa: S105 (a planted stand-in, not a secret)
PRIVATE_BLOCK = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1\n-----END OPENSSH PRIVATE KEY-----"
)


class Recorder:
    """A runner that records every call and answers with fixed text; nothing is started."""

    def __init__(self, answer: str = "ok\n") -> None:
        self.calls: list[tuple[str, ...]] = []
        self.answer = answer

    def __call__(self, argv: Sequence[str], timeout: int) -> tuple[int, str]:
        if isinstance(argv, str):  # an argument list, never one string
            raise TypeError
        self.calls.append(tuple(argv))
        if tuple(argv[:3]) == (look.DOCKER, "ps", "--format") and argv[3] == "{{.Names}}":
            return 0, "web\nbad name;rm\n"
        return 0, self.answer


class TableTests(unittest.TestCase):
    def test_every_step_of_every_check_is_read_only(self) -> None:
        look.validate_table()

    def test_mx1_edge1_and_the_second_hop_are_never_a_host(self) -> None:
        for host in look.NEVER_HOSTS:
            self.assertNotIn(host, look.HOSTS)

    def test_no_word_of_any_command_is_a_write_word(self) -> None:
        for steps in look.CHECKS.values():
            for step in steps:
                if isinstance(step, look.Run):
                    for word in step.argv[1:]:
                        self.assertNotIn(word, look._FORBIDDEN_WORDS)

    def test_only_four_programs_are_ever_started(self) -> None:
        programs = {
            step.argv[0]
            for steps in look.CHECKS.values()
            for step in steps
            if isinstance(step, look.Run)
        }
        self.assertEqual(programs, {look.SYSTEMCTL, look.DOCKER, look.JOURNALCTL, look.SS})

    def test_a_journal_read_is_bounded_and_not_a_follow(self) -> None:
        for steps in look.CHECKS.values():
            for step in steps:
                if isinstance(step, look.Run) and step.argv[0] == look.JOURNALCTL:
                    self.assertLessEqual(int(step.argv[step.argv.index("-n") + 1]), 500)
                    self.assertNotIn("-f", step.argv)

    def test_the_inspect_format_never_reads_the_environment_or_a_mount(self) -> None:
        for forbidden in (".Config.Env", ".Mounts", ".Config.Labels", ".HostConfig"):
            self.assertNotIn(forbidden, look.INSPECT_FORMAT)

    def test_the_sudoers_grant_is_the_one_program_with_no_argument(self) -> None:
        self.assertIn(f'NOPASSWD: {look.PROGRAM_PATH} ""', look.SUDOERS_LINES[1])
        self.assertEqual(len(look.SUDOERS_LINES), 2)
        self.assertNotIn("ALL, ", look.SUDOERS_LINES[1])
        self.assertEqual(look.KEY_OPTIONS, f'restrict,command="sudo {look.PROGRAM_PATH}"')

    def test_no_work_item_reference_in_the_shipped_source(self) -> None:
        for name in ("host_look.py", "host_look_client.py"):
            text = (Path(__file__).parent / name).read_text()
            self.assertIsNone(re.search(r"#\d{3,}|workspace/\d", text), name)


class RequestTests(unittest.TestCase):
    def test_a_known_check_name_alone_is_accepted(self) -> None:
        for name in look.CHECKS:
            self.assertEqual(look.parse_request(name), name)

    def test_everything_else_is_refused(self) -> None:
        for text in (
            None, "", " ", "UNITS", "units ", " units", "units\n", "units extra", "units;id",
            "units && reboot", "$(id)", "`id`", "../units", "/bin/sh", "-n", "restart",
            "restart docker.service", "units\x00", "a" * 40, "mx1", "look units",
        ):  # fmt: skip
            self.assertIsNone(look.parse_request(text), repr(text))

    def test_serve_refuses_an_argument_and_a_bad_request_and_starts_nothing(self) -> None:
        recorder = Recorder()
        for env, argv, code in (
            ({"SSH_ORIGINAL_COMMAND": "units"}, ["units"], 20),
            ({"SSH_ORIGINAL_COMMAND": "units;id"}, [], 20),
            ({"SSH_ORIGINAL_COMMAND": "restart-docker"}, [], 20),
            ({}, [], 20),
        ):
            self.assertEqual(look.serve(env, argv, recorder)[0], code)
        self.assertEqual(recorder.calls, [])

    def test_serve_runs_a_named_check_as_argument_lists_only(self) -> None:
        recorder = Recorder()
        code, text = look.serve({"SSH_ORIGINAL_COMMAND": "units"}, [], recorder)
        self.assertEqual(code, 0)
        self.assertTrue(text.startswith("host-look check=units\n"))
        self.assertEqual(len(recorder.calls), 3)
        for call in recorder.calls:
            self.assertTrue(call[0].startswith("/"))

    def test_a_container_name_that_is_not_plain_is_never_passed_on(self) -> None:
        recorder = Recorder()
        look.serve({"SSH_ORIGINAL_COMMAND": "container-health"}, [], recorder)
        inspected = [call for call in recorder.calls if call[1] == "inspect"]
        self.assertEqual([call[-1] for call in inspected], ["web"])
        self.assertEqual(inspected[0][2], "--format")
        self.assertEqual(inspected[0][3], look.INSPECT_FORMAT)


REFUSED_STEPS: tuple[tuple[str, look.Step], ...] = (
    ("systemctl restart", look.Run((look.SYSTEMCTL, "restart", "docker.service"))),
    ("systemctl stop", look.Run((look.SYSTEMCTL, "stop", "ssh.service"))),
    ("systemctl enable --now", look.Run((look.SYSTEMCTL, "enable", "--now", "docker.service"))),
    ("systemctl status of an unlisted unit", look.Run((look.SYSTEMCTL, "status", "cron.service"))),
    ("docker rm", look.Run((look.DOCKER, "rm", "-f", "web"))),
    ("docker exec", look.Run((look.DOCKER, "exec", "web", "sh"))),
    ("docker run", look.Run((look.DOCKER, "run", "alpine"))),
    ("docker ps with another format", look.Run((look.DOCKER, "ps", "--format", "{{json .}}"))),
    ("docker inspect with the environment", look.EachContainer("{{.Config.Env}}")),
    (
        "journalctl vacuum",
        look.Run((look.JOURNALCTL, "-u", "docker.service", "-n", "5", "--vacuum-size=1M")),
    ),
    ("journalctl follow", look.Run((look.JOURNALCTL, "-u", "docker.service", "-n", "5", "-f"))),
    (
        "journalctl of an unlisted unit",
        look.Run((look.JOURNALCTL, "-u", "cron.service", "-n", "5")),
    ),
    (
        "journalctl over the bound",
        look.Run((look.JOURNALCTL, "-u", "docker.service", "-n", "100000")),
    ),
    ("a shell", look.Run(("/bin/sh", "-c", "id"))),
    ("a relative program", look.Run(("systemctl", "is-active", "docker.service"))),
    ("rm", look.Run(("/bin/rm", "-rf", "/etc/branchleft"))),
    ("tee", look.Run(("/usr/bin/tee", "/etc/passwd"))),
    (
        "a secret file digest",
        look.Digest("/etc/branchleft/secrets/restore-drill-primary-secret-access-key"),
    ),
    ("a secret file tail", look.Tail("/etc/branchleft/control-plane.env")),
    ("break-glass names", look.Names("/etc/branchleft/break-glass")),
    ("a path walk", look.Names("/etc/branchleft/../shadow")),
)


class RefusalTests(unittest.TestCase):
    def test_each_write_or_unlisted_step_is_refused(self) -> None:
        for label, step in REFUSED_STEPS:
            with self.subTest(label), self.assertRaises(look.NotReadOnly):
                look.assert_read_only(step)

    def test_a_table_with_a_write_in_it_runs_nothing(self) -> None:
        recorder = Recorder()
        poisoned = {
            "units": (
                look.Run((look.SYSTEMCTL, "is-active", "docker.service")),
                look.Run((look.SYSTEMCTL, "restart", "docker.service")),
            )
        }
        with mock.patch.object(look, "CHECKS", poisoned), self.assertRaises(look.NotReadOnly):
            look.run_check("units", recorder)
        self.assertEqual(recorder.calls, [], "the read before the write must not have run")
        with mock.patch.object(look, "CHECKS", poisoned):
            code, text = look.serve({"SSH_ORIGINAL_COMMAND": "units"}, [], recorder)
        self.assertEqual(code, 40)
        self.assertIn("not-read-only", text)
        self.assertEqual(recorder.calls, [])


class SabotageTests(unittest.TestCase):
    """Red then green: the guard removed lets a write through, the guard in place refuses it."""

    def test_without_the_guard_a_write_reaches_the_runner_with_it_the_runner_never_does(
        self,
    ) -> None:
        poisoned = {"units": (look.Run((look.SYSTEMCTL, "restart", "docker.service")),)}
        # Red: the guard removed. The write is run.
        red = Recorder()
        with (
            mock.patch.object(look, "CHECKS", poisoned),
            mock.patch.object(look, "assert_read_only", lambda step: None),
        ):
            look.run_check("units", red)
        self.assertEqual(red.calls, [(look.SYSTEMCTL, "restart", "docker.service")])
        # Green: the guard in place. Nothing is run.
        green = Recorder()
        with mock.patch.object(look, "CHECKS", poisoned), self.assertRaises(look.NotReadOnly):
            look.run_check("units", green)
        self.assertEqual(green.calls, [])

    def test_without_the_list_an_outside_check_is_accepted_with_it_it_is_not(self) -> None:
        # Red: a parse that only checks the shape accepts a well-formed name outside the table.

        def shape_only(text: str) -> str | None:
            return text if look.CHECK_NAME.fullmatch(text) else None

        self.assertEqual(shape_only("restart-docker"), "restart-docker")
        # Green: the real parse also needs the name to be in the table.
        self.assertIsNone(look.parse_request("restart-docker"))

    def test_without_the_enum_an_outside_host_is_accepted_with_it_it_is_not(self) -> None:
        env = {
            "HOST": "mx1",
            "CHECK": "units",
            "TARGETS": json.dumps({"mx1": "ansible-look@192.0.2.9"}),
        }
        # Red: the enum removed from the module lets the host through to a target.
        with mock.patch.object(look, "HOSTS", ("mx1", *look.HOSTS)):
            self.assertEqual(client.read_inputs(env)[0], "mx1")
        # Green: the real list refuses it.
        with self.assertRaises(client.Refused):
            client.read_inputs(env)


class RedactionTests(unittest.TestCase):
    def test_secret_shapes_are_removed(self) -> None:
        text = (
            f"password={SECRET_WORD}\nAPI_TOKEN: abcd1234\nurl=https://user:{SECRET_WORD}@h.example/x\n"
            f"Authorization: Bearer abcdefghijklmnop12345\n{PRIVATE_BLOCK}\n"
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghij\n"
            "gh ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
            "blob QWxhZGRpbjpvcGVuIHNlc2FtZTEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbg\n"
        )
        out = look.redact(text)
        for leaked in (
            SECRET_WORD,
            "abcd1234",
            "AAAAB3NzaC1",
            "eyJzdWIi",
            "ghp_abcdef",
            "QWxhZGRpbjpv",
            "abcdefghijklmnop12345",
        ):
            self.assertNotIn(leaked, out)

    def test_a_digest_and_ordinary_lines_are_kept(self) -> None:
        digest = "a" * 64
        line = (
            f"/usr/local/sbin/pull-trigger {digest}\nsha256:{'b' * 64}\n"
            "active\nweb image=ghost:6 health=healthy\n"
        )
        self.assertEqual(look.redact(line), line)

    def test_a_check_prints_redacted_output(self) -> None:
        recorder = Recorder(f"token={SECRET_WORD}\n")
        text = look.run_check("containers", recorder)
        self.assertNotIn(SECRET_WORD, text)


class ClientTests(unittest.TestCase):
    ENV = {
        "HOST": "ops1",
        "CHECK": "units",
        "TARGETS": json.dumps(
            {"ops1": "ansible-look@198.51.100.7", "app1": "ansible-look@198.51.100.8"}
        ),
        "KEY": "KEYBODY",
        "KNOWN_HOSTS": "198.51.100.7 ssh-ed25519 AAAA",
        "JUMP_HOST": "jump@203.0.113.1",
        "JUMP_KEY": "JUMPKEYBODY",
    }

    def test_an_input_outside_the_lists_is_refused_before_any_connection(self) -> None:
        for host, check in (
            ("mx1", "units"),
            ("edge1", "units"),
            ("edget", "units"),
            ("ops1; id", "units"),
            ("ops1", "restart"),
            ("ops1", "units; id"),
            ("", ""),
        ):
            recorder = Recorder()
            code, text = client.look_at({**self.ENV, "HOST": host, "CHECK": check}, recorder)
            self.assertEqual(code, 2, (host, check))
            self.assertIn("refused", text)
            self.assertEqual(recorder.calls, [])

    def test_a_target_that_is_not_a_plain_user_at_address_is_refused(self) -> None:
        for target in ("-oProxyCommand=id", "a b@c", "ansible-look@h;id", "ansible-look@", ""):
            env = {**self.ENV, "TARGETS": json.dumps({"ops1": target})}
            code, _ = client.look_at(env, Recorder())
            self.assertEqual(code, 2, target)

    def test_the_one_remote_word_is_the_check_and_the_call_is_an_argument_list(self) -> None:
        recorder = Recorder("host-look check=units\nactive\n")
        code, text = client.look_at(self.ENV, recorder)
        self.assertEqual(code, 0)
        (argv,) = recorder.calls
        self.assertEqual(argv[0], "ssh")
        self.assertEqual(argv[-3:], ("--", "ansible-look@198.51.100.7", "units"))
        self.assertIn("ProxyJump=jump_hop", argv)
        self.assertTrue(text.startswith("host-look host=ops1 check=units exit=0\n"))

    def test_the_address_never_reaches_the_log(self) -> None:
        recorder = Recorder("ssh: connect to host 198.51.100.7 port 22: refused via 203.0.113.1\n")
        _, text = client.look_at(self.ENV, recorder)
        self.assertNotIn("198.51.100.7", text)
        self.assertNotIn("203.0.113.1", text)

    def test_a_host_in_the_second_hop_list_goes_through_both_hops(self) -> None:
        env = {
            **self.ENV,
            "JUMP2_HOST": "hop@203.0.113.2",
            "JUMP2_KEY": "K2",
            "JUMP2_HOSTS": "ansible-look@198.51.100.7\n",
        }
        recorder = Recorder()
        client.look_at(env, recorder)
        self.assertIn("ProxyJump=jump_hop,jump_hop2", recorder.calls[0])
        other = Recorder()
        client.look_at({**env, "HOST": "app1"}, other)
        self.assertIn("ProxyJump=jump_hop", other.calls[0])

    def test_the_key_files_are_private_and_gone_after(self) -> None:
        seen: list[Path] = []

        def runner(argv: Sequence[str], timeout: int) -> tuple[int, str]:
            key = Path(argv[argv.index("-i") + 1])
            seen.append(key)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            return 0, ""

        client.look_at(self.ENV, runner)
        self.assertFalse(seen[0].exists())

    def test_main_masks_the_addresses_before_anything_else(self) -> None:
        out = io.StringIO()
        with (
            mock.patch.dict("os.environ", self.ENV, clear=True),
            mock.patch.object(client, "run_ssh", Recorder()),
            mock.patch("sys.stdout", out),
        ):
            client.main()
        self.assertTrue(out.getvalue().startswith("::add-mask::ansible-look@198.51.100.7\n"))


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text()
        self.doc = yaml.safe_load(self.text)
        self.inputs = self.doc[True]["workflow_dispatch"]["inputs"]

    def test_the_only_trigger_is_a_dispatch(self) -> None:
        self.assertEqual(set(self.doc[True]), {"workflow_dispatch"})

    def test_the_choices_are_exactly_the_hosts_and_the_checks(self) -> None:
        self.assertEqual(self.inputs["host"]["options"], sorted(look.HOSTS))
        self.assertEqual(self.inputs["check"]["options"], sorted(look.CHECKS))
        self.assertEqual({i["type"] for i in self.inputs.values()}, {"choice"})

    def test_mx1_and_edge1_are_named_nowhere_as_a_choice(self) -> None:
        for name in look.NEVER_HOSTS:
            self.assertNotIn(name, self.inputs["host"]["options"])

    def test_no_input_or_event_text_is_in_a_command(self) -> None:
        for job in self.doc["jobs"].values():
            for step in job["steps"]:
                run = step.get("run", "")
                self.assertNotRegex(run, r"\$\{\{")
                self.assertNotIn("inputs", run)

    def test_the_inputs_reach_the_program_by_environment_only(self) -> None:
        step = self.doc["jobs"]["look"]["steps"][1]
        self.assertEqual(step["env"]["HOST"], "${{ inputs.host }}")
        self.assertEqual(step["env"]["CHECK"], "${{ inputs.check }}")
        self.assertEqual(step["run"], "python3 ansible/tools/host_look_client.py")

    def test_the_job_is_main_only_read_only_and_in_its_own_environment(self) -> None:
        job = self.doc["jobs"]["look"]
        self.assertEqual(job["environment"], "host-look")
        self.assertEqual(job["if"], "github.ref == 'refs/heads/main'")
        self.assertEqual(self.doc["permissions"], {"contents": "read"})
        self.assertNotIn("write", self.text.replace("read-only", ""))

    def test_secrets_are_read_in_the_one_step_and_the_checkout_keeps_no_token(self) -> None:
        steps = self.doc["jobs"]["look"]["steps"]
        self.assertNotIn("secrets.", json.dumps(steps[0]))
        self.assertIs(steps[0]["with"]["persist-credentials"], False)
        names = set(re.findall(r"secrets\.([A-Z0-9_]+)", self.text))
        self.assertEqual(
            names,
            {
                "HOST_LOOK_TARGETS",
                "HOST_LOOK_KEY",
                "ANSIBLE_KNOWN_HOSTS",
                "SSH_JUMP_HOST",
                "SSH_JUMP_KEY",
                "SSH_JUMP2_HOST",
                "SSH_JUMP2_KEY",
                "ANSIBLE_JUMP2_HOSTS",
            },
        )
        self.assertNotIn("SSH_APPLY_KEY", self.text)
        self.assertNotIn("ANSIBLE_CHECK_KEY", self.text)
        self.assertNotIn("ANSIBLE_HOSTS", names)

    def test_every_action_is_pinned_to_a_commit(self) -> None:
        for uses in re.findall(r"uses:\s*(\S+)", self.text):
            self.assertRegex(uses, r"@[0-9a-f]{40}\Z")


if __name__ == "__main__":
    unittest.main()
