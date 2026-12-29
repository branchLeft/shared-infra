"""Tests for publish_host_secrets: the checks run first, and nothing is written unless they pass.

Every ssh and gh call is a fake. No test reaches a host, a key or GitHub.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import stat
import struct
import sys
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_look  # noqa: E402
import host_secret_values as hsv  # noqa: E402
import publish_host_secrets as phs  # noqa: E402

LOGIN = "ansible-look"
PASS = phs.Probe(returncode=255, stderr="user@host: Permission denied (publickey).\n")
REFUSED = phs.Probe(
    returncode=255,
    stderr="Host key verification failed.\n",
)
CHANGED = phs.Probe(
    returncode=255,
    stderr=(
        "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED @@@\nHost key verification failed.\n"
    ),
)
UNREACHABLE = phs.Probe(returncode=255, stderr="ssh: connect to host 10.0.0.1 port 22: Timed out\n")


def key_line(seed: str) -> str:
    """A well-formed ed25519 public line, its key bytes made from a seed (no real key)."""
    key = hashlib.sha256(seed.encode()).digest()
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + key
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def facts_for() -> list[hsv.HostFact]:
    return [
        hsv.HostFact(name, f"10.0.0.{index + 10}", key_line(name))
        for index, name in enumerate(host_look.HOSTS)
    ]


def address_of(facts: Sequence[hsv.HostFact], name: str) -> str:
    return next(fact.address for fact in facts if fact.name == name)


class FakeSsh:
    """Answers each check by the address it is run against, and records what it was given."""

    def __init__(self, answers: dict[str, phs.Probe] | None = None) -> None:
        self.answers = answers or {}
        self.argvs: list[list[str]] = []
        self.file_lines: list[str] = []
        self.file_modes: list[int] = []
        self.files: list[Path] = []

    def __call__(self, argv: Sequence[str]) -> phs.Probe:
        argv = list(argv)
        self.argvs.append(argv)
        option = next(item for item in argv if item.startswith("UserKnownHostsFile="))
        path = Path(option.split("=", 1)[1])
        self.files.append(path)
        self.file_lines.append(path.read_text())
        self.file_modes.append(stat.S_IMODE(path.stat().st_mode))
        address = argv[-2].split("@", 1)[1]
        return self.answers.get(address, PASS)


class FakeGh:
    """Records each `gh secret set`: its arguments, and the value it was given on standard input."""

    def __init__(self, fail_on: str | None = None) -> None:
        self.fail_on = fail_on
        self.calls: list[tuple[list[str], bytes]] = []

    def __call__(self, argv: Sequence[str], body: bytes) -> int:
        self.calls.append((list(argv), body))
        if self.fail_on is not None and argv[3] == self.fail_on:
            return 1
        return 0


class PublishTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.root = Path(self._directory.name)
        self.facts = facts_for()
        self.facts_path = self.root / "facts.json"
        self.facts_path.write_text(
            json.dumps(
                [
                    {"name": fact.name, "address": fact.address, "host_key": fact.host_key}
                    for fact in self.facts
                ]
            )
        )

    def tearDown(self) -> None:
        self._directory.cleanup()

    def run_main(
        self,
        ssh: FakeSsh,
        gh: FakeGh,
        extra: Sequence[str] = (),
        facts_path: Path | None = None,
    ) -> tuple[int, str, str]:
        argv = ["--facts", str(facts_path or self.facts_path), "--login", LOGIN, *extra]
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = phs.main(argv, ssh=ssh, gh=gh)
        return code, out.getvalue(), err.getvalue()


class ChecksRunBeforeAnyWrite(PublishTestCase):
    def test_a_host_key_line_that_does_not_match_stops_before_any_write(self) -> None:
        # The red-then-green case: a single bad known-hosts line must leave every secret alone.
        ssh = FakeSsh({address_of(self.facts, "app1"): REFUSED})
        gh = FakeGh()
        code, out, err = self.run_main(ssh, gh, extra=["--jump", "edge1"])
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        self.assertEqual(gh.calls, [])
        self.assertIn("app1", err)
        self.assertNotIn(self.facts[0].host_key, out + err)

    def test_a_changed_host_key_stops_before_any_write(self) -> None:
        ssh = FakeSsh({address_of(self.facts, "db1"): CHANGED})
        gh = FakeGh()
        code, _, _ = self.run_main(ssh, gh)
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        self.assertEqual(gh.calls, [])

    def test_an_unreachable_host_is_not_a_pass(self) -> None:
        ssh = FakeSsh({address_of(self.facts, "ops1"): UNREACHABLE})
        gh = FakeGh()
        code, _, err = self.run_main(ssh, gh)
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        self.assertEqual(gh.calls, [])
        self.assertIn("ops1", err)

    def test_every_host_is_checked_so_a_bad_last_line_is_still_found(self) -> None:
        last = self.facts[-1].name
        ssh = FakeSsh({address_of(self.facts, last): REFUSED})
        gh = FakeGh()
        code, _, err = self.run_main(ssh, gh)
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        self.assertEqual(len(ssh.argvs), len(self.facts))
        self.assertIn(last, err)
        self.assertEqual(gh.calls, [])

    def test_bad_facts_stop_before_any_check_or_write(self) -> None:
        bad = self.root / "bad.json"
        bad.write_text(json.dumps([{"name": "app1", "address": "10.0.0.1", "host_key": "x"}]))
        ssh = FakeSsh()
        gh = FakeGh()
        code, _, err = self.run_main(ssh, gh, facts_path=bad)
        self.assertEqual(code, phs.EXIT_LISTS_REFUSED)
        self.assertEqual(ssh.argvs, [])
        self.assertEqual(gh.calls, [])
        self.assertIn("app1", err)

    def test_an_unreadable_facts_file_writes_nothing(self) -> None:
        ssh = FakeSsh()
        gh = FakeGh()
        code, _, _ = self.run_main(ssh, gh, facts_path=self.root / "missing.json")
        self.assertEqual(code, phs.EXIT_LISTS_REFUSED)
        self.assertEqual(gh.calls, [])


class ChecksAreStrict(PublishTestCase):
    def test_each_check_is_strict_and_sees_only_its_own_line(self) -> None:
        ssh = FakeSsh()
        gh = FakeGh()
        code, _, _ = self.run_main(ssh, gh)
        self.assertEqual(code, phs.EXIT_WRITTEN)
        self.assertEqual(len(ssh.argvs), len(self.facts))
        for index, argv in enumerate(ssh.argvs):
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("BatchMode=yes", argv)
            self.assertIn("IdentitiesOnly=yes", argv)
            self.assertIn(f"GlobalKnownHostsFile={os.devnull}", argv)
            self.assertNotIn("StrictHostKeyChecking=no", argv)
            self.assertNotIn("StrictHostKeyChecking=accept-new", argv)
            self.assertEqual(
                ssh.file_lines[index], f"{self.facts[index].address} {self.facts[index].host_key}\n"
            )

    def test_the_check_file_is_mode_0600_and_removed_afterwards(self) -> None:
        ssh = FakeSsh()
        code, _, _ = self.run_main(ssh, FakeGh())
        self.assertEqual(code, phs.EXIT_WRITTEN)
        self.assertTrue(all(mode == 0o600 for mode in ssh.file_modes))
        self.assertTrue(ssh.files)
        for path in ssh.files:
            self.assertFalse(path.exists())
            self.assertFalse(path.parent.exists())

    def test_the_check_file_is_removed_even_when_a_check_fails(self) -> None:
        ssh = FakeSsh({address_of(self.facts, "app1"): REFUSED})
        code, _, _ = self.run_main(ssh, FakeGh())
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        for path in ssh.files:
            self.assertFalse(path.exists())

    def test_a_login_refused_after_the_key_matched_is_a_pass(self) -> None:
        self.assertTrue(phs.host_key_matched(PASS))
        self.assertFalse(phs.host_key_matched(REFUSED))
        self.assertFalse(phs.host_key_matched(CHANGED))
        self.assertFalse(phs.host_key_matched(UNREACHABLE))
        self.assertTrue(phs.host_key_matched(phs.Probe(0, "")))


class WritesAfterChecks(PublishTestCase):
    def test_every_environment_secret_is_written_once_per_environment(self) -> None:
        ssh = FakeSsh()
        gh = FakeGh()
        code, out, _ = self.run_main(
            ssh, gh, extra=["--push", "app1", "--jump", "edge1", "--jump2", "edget"]
        )
        self.assertEqual(code, phs.EXIT_WRITTEN)
        written = [(argv[3], argv[5]) for argv, _ in gh.calls]
        self.assertIn(("SSH_HOSTS", "ansible-plan"), written)
        self.assertIn(("SSH_HOSTS", "ansible-hosts"), written)
        self.assertIn(("SSH_KNOWN_HOSTS", "control-plane-step"), written)
        self.assertIn(("SSH_JUMP_HOST", "control-plane-step"), written)
        self.assertIn(("SSH_JUMP2_HOSTS", "ansible-hosts"), written)
        self.assertIn(("SSH_PUSH_HOSTS", "ansible-plan"), written)
        for argv, _ in gh.calls:
            self.assertEqual(argv[:3], ["gh", "secret", "set"])
            self.assertEqual(argv[6:8], ["--repo", phs.REPOSITORY])

    def test_checks_all_finish_before_the_first_write(self) -> None:
        order: list[str] = []

        def ssh(argv: Sequence[str]) -> phs.Probe:
            order.append("check")
            return PASS

        def gh(argv: Sequence[str], body: bytes) -> int:
            order.append("write")
            return 0

        code, _, _ = self.run_main(ssh, gh)  # type: ignore[arg-type]
        self.assertEqual(code, phs.EXIT_WRITTEN)
        first_write = order.index("write")
        self.assertTrue(all(step == "check" for step in order[:first_write]))
        self.assertEqual(order[:first_write].count("check"), len(self.facts))

    def test_values_go_on_standard_input_and_never_in_argv_or_output(self) -> None:
        ssh = FakeSsh()
        gh = FakeGh()
        code, out, err = self.run_main(ssh, gh, extra=["--jump", "edge1"])
        self.assertEqual(code, phs.EXIT_WRITTEN)
        self.assertTrue(gh.calls)
        for argv, body in gh.calls:
            self.assertTrue(body)
            joined = " ".join(argv)
            for fact in self.facts:
                self.assertNotIn(fact.host_key, joined)
                self.assertNotIn(fact.address, joined)
        printed = out + err
        for fact in self.facts:
            self.assertNotIn(fact.host_key, printed)
            self.assertNotIn(fact.address, printed)
        self.assertNotIn(LOGIN + "@", printed)

    def test_a_write_failure_stops_and_names_only_the_secret(self) -> None:
        ssh = FakeSsh()
        gh = FakeGh(fail_on="SSH_KNOWN_HOSTS")
        code, out, err = self.run_main(ssh, gh)
        self.assertEqual(code, phs.EXIT_WRITE)
        self.assertIn("SSH_KNOWN_HOSTS", out)
        self.assertNotIn("ansible-look@", out + err)
        self.assertEqual(gh.calls[-1][0][3], "SSH_KNOWN_HOSTS")

    def test_a_missing_jump2_is_left_out_of_the_writes(self) -> None:
        gh = FakeGh()
        code, _, _ = self.run_main(FakeSsh(), gh)
        self.assertEqual(code, phs.EXIT_WRITTEN)
        names = {argv[3] for argv, _ in gh.calls}
        self.assertNotIn("SSH_JUMP2_HOST", names)
        self.assertNotIn("SSH_JUMP2_HOSTS", names)
        self.assertNotIn("SSH_PUSH_HOSTS", names)


class ListsAreBuiltFromTheFacts(unittest.TestCase):
    def test_jump2_list_names_the_jump2_host_by_its_fact(self) -> None:
        facts = facts_for()
        values = phs.build_lists(facts, LOGIN, [], None, "edge1")
        edge = next(fact for fact in facts if fact.name == "edge1")
        self.assertEqual(values["SSH_JUMP2_HOST"], f"{LOGIN}@{edge.address}")
        self.assertEqual(values["ANSIBLE_JUMP2_HOSTS"], f"{LOGIN}@{edge.address}\n")

    def test_an_unknown_jump2_name_is_refused_before_any_check(self) -> None:
        with self.assertRaises(hsv.HostSecretError):
            phs.build_lists(facts_for(), LOGIN, [], None, "not-a-host")

    def test_the_known_hosts_list_has_one_line_per_host(self) -> None:
        values = phs.build_lists(facts_for(), LOGIN, [], None, None)
        self.assertEqual(len(values["ANSIBLE_KNOWN_HOSTS"].splitlines()), len(host_look.HOSTS))


class CheckFileHygiene(unittest.TestCase):
    def test_a_check_file_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            folder = Path(raw)
            phs.write_known_hosts_line(folder, 0, "10.0.0.1 ssh-ed25519 AAA\n")
            with self.assertRaises(FileExistsError):
                phs.write_known_hosts_line(folder, 0, "10.0.0.2 ssh-ed25519 BBB\n")

    def test_the_ssh_argv_never_uses_a_shell_string(self) -> None:
        known = Path(tempfile.gettempdir()) / "known_hosts_check"
        argv = phs.ssh_check_argv(known, LOGIN, "10.0.0.1")
        self.assertEqual(argv[0], "ssh")
        self.assertTrue(all(isinstance(item, str) for item in argv))
        self.assertEqual(argv[-2], f"{LOGIN}@10.0.0.1")
        self.assertEqual(argv[-1], "true")


if __name__ == "__main__":
    unittest.main()
