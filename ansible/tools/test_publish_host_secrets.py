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
VIA = "via-user"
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
DENIED_UNREACHABLE = phs.Probe(
    returncode=255, stderr="ssh: connect to host 10.0.0.1 port 22: Permission denied\n"
)
HOP_REFUSED = phs.Probe(
    returncode=255, stderr="via-user@10.0.0.5: Permission denied (publickey).\n"
)
SECOND_HOP_EXPECTED = {"appt1", "dbt1"}


def key_line(seed: str) -> str:
    """A well-formed ed25519 public line, its key bytes made from a seed (no real key)."""
    key = hashlib.sha256(seed.encode()).digest()
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + key
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


def facts_for() -> list[hsv.HostFact]:
    return [
        hsv.HostFact(name, f"10.0.0.{index + 10}", key_line(name))
        for index, name in enumerate(phs.RELEASE_HOSTS)
    ]


def address_of(facts: Sequence[hsv.HostFact], name: str) -> str:
    return next(fact.address for fact in facts if fact.name == name)


def passing(address: str) -> phs.Probe:
    """What ssh prints when the key matched and the checked host refused the login."""
    return phs.Probe(returncode=255, stderr=f"{LOGIN}@{address}: Permission denied (publickey).\n")


def parse_config(text: str) -> dict[str, dict[str, str]]:
    """Read an ssh config into stanzas: Host pattern to its keyword and value pairs, in order."""
    stanzas: dict[str, dict[str, str]] = {}
    # A keyword before any Host line lands in a stanza named "", which no test reads.
    current: dict[str, str] = {}
    stanzas[""] = current
    for raw in text.splitlines():
        if not raw.strip():
            continue
        keyword, _, value = raw.strip().partition(" ")
        if keyword == "Host":
            current = {}
            stanzas[value] = current
        else:
            current[keyword] = value
    return stanzas


class FakeSsh:
    """Answers each check by the checked host's address, read from the config it is given."""

    def __init__(self, answers: dict[str, phs.Probe] | None = None) -> None:
        self.answers = answers or {}
        self.argvs: list[list[str]] = []
        self.configs: list[dict[str, dict[str, str]]] = []
        self.config_texts: list[str] = []
        self.file_lines: list[str] = []
        self.file_modes: list[int] = []
        self.files: list[Path] = []
        self.stanza_files: list[dict[str, str]] = []

    def __call__(self, argv: Sequence[str]) -> phs.Probe:
        argv = list(argv)
        self.argvs.append(argv)
        config_path = Path(argv[2])
        text = config_path.read_text()
        self.config_texts.append(text)
        stanzas = parse_config(text)
        self.configs.append(stanzas)
        target = stanzas["target"]
        path = Path(target["UserKnownHostsFile"])
        self.files.append(path)
        self.file_lines.append(path.read_text())
        self.file_modes.append(stat.S_IMODE(path.stat().st_mode))
        # The files are removed when the run ends, so each stanza's file is read during the call.
        self.stanza_files.append(
            {
                alias: Path(stanzas[alias]["UserKnownHostsFile"]).read_text()
                for alias in ("hop-edge1", "hop-edget", "target")
            }
        )
        address = target["HostName"]
        return self.answers.get(address, passing(address))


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
        # The committed look_known_hosts in the tests is one made from the same facts, never the
        # real file, which the plan keeps complete on its own schedule.
        self.known_path = self.root / "look_known_hosts"
        self.write_committed([(fact.name, fact.host_key) for fact in self.facts])
        saved = phs.KNOWN_HOSTS_PATH
        phs.KNOWN_HOSTS_PATH = self.known_path
        self.addCleanup(setattr, phs, "KNOWN_HOSTS_PATH", saved)

    def write_committed(self, lines: Sequence[tuple[str, str]]) -> None:
        self.known_path.write_text("".join(f"{name} {key}\n" for name, key in lines))

    def tearDown(self) -> None:
        self._directory.cleanup()

    def run_main(
        self,
        ssh: FakeSsh,
        gh: FakeGh,
        extra: Sequence[str] = (),
        facts_path: Path | None = None,
    ) -> tuple[int, str, str]:
        argv = [
            "--facts",
            str(facts_path or self.facts_path),
            "--login",
            LOGIN,
            "--via",
            VIA,
            *extra,
        ]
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
        code, out, err = self.run_main(ssh, gh)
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
        self.assertIn("shows as NOT verified", err)
        self.assertEqual(gh.calls, [])

    def test_a_hop_that_refuses_the_login_stops_the_run(self) -> None:
        # Through the chain, a refusal at edge1 prints edge1's address and the --via user.
        ssh = FakeSsh({address_of(self.facts, "app1"): HOP_REFUSED})
        gh = FakeGh()
        code, _, err = self.run_main(ssh, gh)
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        self.assertEqual(gh.calls, [])
        self.assertIn("app1", err)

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

    def test_a_malformed_via_login_is_refused_before_any_check(self) -> None:
        ssh = FakeSsh()
        gh = FakeGh()
        argv = ["--facts", str(self.facts_path), "--login", LOGIN, "--via", "Not A Login"]
        with contextlib.redirect_stderr(io.StringIO()):
            code = phs.main(argv, ssh=ssh, gh=gh)
        self.assertEqual(code, phs.EXIT_LISTS_REFUSED)
        self.assertEqual(ssh.argvs, [])
        self.assertEqual(gh.calls, [])


class ChecksAreStrict(PublishTestCase):
    def test_each_check_runs_its_own_config_and_sees_only_its_own_line(self) -> None:
        ssh = FakeSsh()
        code, _, _ = self.run_main(ssh, FakeGh())
        self.assertEqual(code, phs.EXIT_WRITTEN)
        self.assertEqual(len(ssh.argvs), len(self.facts))
        for index, argv in enumerate(ssh.argvs):
            self.assertEqual(argv[:2], ["ssh", "-F"])
            self.assertEqual(argv[3:], ["target", "true"])
            self.assertEqual(
                ssh.file_lines[index], f"{self.facts[index].address} {self.facts[index].host_key}\n"
            )

    def test_the_config_is_strict_and_trusts_no_global_file(self) -> None:
        ssh = FakeSsh()
        code, _, _ = self.run_main(ssh, FakeGh())
        self.assertEqual(code, phs.EXIT_WRITTEN)
        for text, stanzas in zip(ssh.config_texts, ssh.configs, strict=True):
            self.assertEqual(list(stanzas)[-1], "*")
            self.assertEqual(stanzas["*"]["StrictHostKeyChecking"], "yes")
            self.assertEqual(stanzas["*"]["GlobalKnownHostsFile"], os.devnull)
            self.assertEqual(stanzas["*"]["BatchMode"], "yes")
            self.assertNotIn("StrictHostKeyChecking no", text)
            self.assertNotIn("accept-new", text)

    def test_the_hops_use_the_via_login_and_the_target_uses_the_pipeline_login(self) -> None:
        ssh = FakeSsh()
        self.run_main(ssh, FakeGh())
        for stanzas in ssh.configs:
            self.assertEqual(stanzas["hop-edge1"]["User"], VIA)
            self.assertEqual(stanzas["hop-edget"]["User"], VIA)
            self.assertEqual(stanzas["target"]["User"], LOGIN)

    def test_the_target_is_offered_no_key_and_no_agent(self) -> None:
        ssh = FakeSsh()
        self.run_main(ssh, FakeGh())
        for stanzas in ssh.configs:
            target = stanzas["target"]
            self.assertEqual(target["IdentityAgent"], "none")
            self.assertEqual(target["IdentityFile"], "none")
            self.assertEqual(target["IdentitiesOnly"], "yes")

    def test_each_stanza_trusts_only_its_own_host_line(self) -> None:
        ssh = FakeSsh()
        self.run_main(ssh, FakeGh())
        by_address = {fact.address: fact for fact in self.facts}
        edge = next(fact for fact in self.facts if fact.name == "edge1")
        edget = next(fact for fact in self.facts if fact.name == "edget")
        for stanzas, files in zip(ssh.configs, ssh.stanza_files, strict=True):
            target_fact = by_address[stanzas["target"]["HostName"]]
            expected = {
                "target": target_fact,
                "hop-edge1": edge,
                "hop-edget": edget,
            }
            for alias, fact in expected.items():
                self.assertEqual(files[alias], f"{fact.address} {fact.host_key}\n")
                self.assertEqual(stanzas[alias]["HostKeyAlias"], fact.address)

    def test_the_proxy_chain_is_right_for_every_host(self) -> None:
        ssh = FakeSsh()
        self.run_main(ssh, FakeGh())
        chains = {}
        for stanzas in ssh.configs:
            name = next(
                fact.name for fact in self.facts if fact.address == stanzas["target"]["HostName"]
            )
            chains[name] = stanzas["target"].get("ProxyJump", "")
        self.assertEqual(chains["edge1"], "")
        for name in ("edget", "app1", "db1", "ops1", "demo1"):
            self.assertEqual(chains[name], "hop-edge1", name)
        for name in SECOND_HOP_EXPECTED:
            self.assertEqual(chains[name], "hop-edge1,hop-edget", name)

    def test_the_check_files_are_mode_0600_and_removed_afterwards(self) -> None:
        ssh = FakeSsh()
        code, _, _ = self.run_main(ssh, FakeGh())
        self.assertEqual(code, phs.EXIT_WRITTEN)
        self.assertTrue(all(mode == 0o600 for mode in ssh.file_modes))
        self.assertTrue(ssh.files)
        for path in ssh.files:
            self.assertFalse(path.exists())
            self.assertFalse(path.parent.exists())

    def test_the_check_files_are_removed_even_when_a_check_fails(self) -> None:
        ssh = FakeSsh({address_of(self.facts, "app1"): REFUSED})
        code, _, _ = self.run_main(ssh, FakeGh())
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        for path in ssh.files:
            self.assertFalse(path.exists())

    def test_a_refused_key_is_never_a_pass_even_with_a_zero_exit(self) -> None:
        self.assertFalse(
            phs.host_key_matched(phs.Probe(0, "Host key verification failed.\n"), LOGIN, "10.0.0.1")
        )

    def test_a_login_refused_after_the_key_matched_is_a_pass(self) -> None:
        self.assertTrue(phs.host_key_matched(passing("10.0.0.1"), LOGIN, "10.0.0.1"))
        self.assertTrue(phs.host_key_matched(phs.Probe(0, ""), LOGIN, "10.0.0.1"))
        self.assertFalse(phs.host_key_matched(REFUSED, LOGIN, "10.0.0.1"))
        self.assertFalse(phs.host_key_matched(CHANGED, LOGIN, "10.0.0.1"))
        self.assertFalse(phs.host_key_matched(UNREACHABLE, LOGIN, "10.0.0.1"))

    def test_d_permission_denied_with_no_login_line_is_a_fail(self) -> None:
        # Unreachable, not a login refusal: "Permission denied" alone must not pass.
        self.assertFalse(phs.host_key_matched(DENIED_UNREACHABLE, LOGIN, "10.0.0.1"))

    def test_e_a_hop_refusing_the_login_is_a_fail(self) -> None:
        # The hop's own line names the --via user and the hop's address, never the checked host.
        probe = phs.Probe(returncode=255, stderr="root@10.0.0.5: Permission denied (publickey).\n")
        self.assertFalse(phs.host_key_matched(probe, LOGIN, "10.0.0.5"))
        self.assertFalse(phs.host_key_matched(HOP_REFUSED, LOGIN, "10.0.0.5"))


class WritesAfterChecks(PublishTestCase):
    def test_exactly_three_secrets_are_written_in_order(self) -> None:
        gh = FakeGh()
        code, _, _ = self.run_main(FakeSsh(), gh)
        self.assertEqual(code, phs.EXIT_WRITTEN)
        written = [(argv[3], argv[5]) for argv, _ in gh.calls]
        self.assertEqual(
            written,
            [
                ("SSH_KNOWN_HOSTS", "ansible-plan"),
                ("SSH_KNOWN_HOSTS", "ansible-hosts"),
                ("SSH_KNOWN_HOSTS", "control-plane-step"),
                ("SSH_HOSTS", "ansible-plan"),
                ("SSH_HOSTS", "ansible-hosts"),
                ("SSH_JUMP2_HOSTS", "ansible-plan"),
                ("SSH_JUMP2_HOSTS", "ansible-hosts"),
            ],
        )
        names = {name for name, _ in written}
        self.assertEqual(names, {"SSH_KNOWN_HOSTS", "SSH_HOSTS", "SSH_JUMP2_HOSTS"})
        for argv, _ in gh.calls:
            self.assertEqual(argv[:3], ["gh", "secret", "set"])
            self.assertEqual(argv[6:8], ["--repo", phs.REPOSITORY])

    def test_the_second_hop_list_is_exactly_the_two_release_hosts_behind_edget(self) -> None:
        gh = FakeGh()
        self.run_main(FakeSsh(), gh)
        jump2 = next(body for argv, body in gh.calls if argv[3] == "SSH_JUMP2_HOSTS")
        lines = jump2.decode().splitlines()
        expected = [
            f"{LOGIN}@{address_of(self.facts, name)}" for name in sorted(SECOND_HOP_EXPECTED)
        ]
        self.assertEqual(lines, expected)
        self.assertNotIn(address_of(self.facts, "edget"), jump2.decode())

    def test_checks_all_finish_before_the_first_write(self) -> None:
        order: list[str] = []

        def ssh(argv: Sequence[str]) -> phs.Probe:
            order.append("check")
            config = parse_config(Path(argv[2]).read_text())
            return passing(config["target"]["HostName"])

        def gh(argv: Sequence[str], body: bytes) -> int:
            order.append("write")
            return 0

        code, _, _ = self.run_main(ssh, gh)  # type: ignore[arg-type]
        self.assertEqual(code, phs.EXIT_WRITTEN)
        first_write = order.index("write")
        self.assertTrue(all(step == "check" for step in order[:first_write]))
        self.assertEqual(order[:first_write].count("check"), len(self.facts))

    def test_values_go_on_standard_input_and_never_in_argv_or_output(self) -> None:
        gh = FakeGh()
        code, out, err = self.run_main(FakeSsh(), gh)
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
        self.assertNotIn(VIA, printed)

    def test_a_write_failure_stops_and_names_only_the_secret(self) -> None:
        gh = FakeGh(fail_on="SSH_KNOWN_HOSTS")
        code, out, err = self.run_main(FakeSsh(), gh)
        self.assertEqual(code, phs.EXIT_WRITE)
        self.assertIn("SSH_KNOWN_HOSTS", out)
        self.assertNotIn("ansible-look@", out + err)
        self.assertEqual(len(gh.calls), 1)

    def test_the_removed_options_are_not_accepted(self) -> None:
        for option in ("--push", "--jump", "--jump2"):
            with self.subTest(option=option), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    phs.main(
                        [
                            "--facts",
                            str(self.facts_path),
                            "--login",
                            LOGIN,
                            "--via",
                            VIA,
                            option,
                            "x",
                        ],
                        ssh=FakeSsh(),
                        gh=FakeGh(),
                    )


class ListsAreBuiltFromTheFacts(unittest.TestCase):
    def test_the_second_hop_set_is_the_release_hosts_behind_edget(self) -> None:
        derived = {target.partition(":")[0] for target in host_look.PERMITOPEN_TARGETS.values()} - {
            "edget"
        }
        self.assertEqual(derived, SECOND_HOP_EXPECTED | {"micros1"})
        self.assertEqual(set(phs.SECOND_HOP_NAMES), SECOND_HOP_EXPECTED)

    def test_the_required_hosts_are_exactly_the_release_hosts_without_micros1(self) -> None:
        self.assertEqual(set(phs.RELEASE_HOSTS), set(host_look.HOSTS) - {"micros1"})
        self.assertEqual(len(phs.RELEASE_HOSTS), len(set(phs.RELEASE_HOSTS)))

    def test_the_known_hosts_list_has_one_line_per_host(self) -> None:
        values = phs.build_lists(hsv.checked_facts(facts_for(), phs.RELEASE_HOSTS), LOGIN)
        self.assertEqual(len(values["SSH_KNOWN_HOSTS"].splitlines()), len(phs.RELEASE_HOSTS))

    def test_a_missing_host_fact_is_refused_before_any_list_is_made(self) -> None:
        facts = facts_for()[:-1]
        with self.assertRaises(hsv.HostSecretError):
            phs.build_lists(hsv.checked_facts(facts, phs.RELEASE_HOSTS), LOGIN)


class RequiredHostSet(PublishTestCase):
    def test_a_micros1_fact_is_refused_and_nothing_is_checked_or_written(self) -> None:
        extra = [*self.facts, hsv.HostFact("micros1", "10.0.0.99", key_line("micros1"))]
        path = self.root / "with_micros1.json"
        path.write_text(
            json.dumps(
                [{"name": f.name, "address": f.address, "host_key": f.host_key} for f in extra]
            )
        )
        # Committed lines for every host, micros1 included, so only the required-set rule refuses.
        self.write_committed([(f.name, f.host_key) for f in extra])
        ssh = FakeSsh()
        gh = FakeGh()
        code, _, _ = self.run_main(ssh, gh, facts_path=path)
        self.assertEqual(code, phs.EXIT_LISTS_REFUSED)
        self.assertEqual(ssh.argvs, [])
        self.assertEqual(gh.calls, [])

    def test_a_missing_release_host_is_refused_and_named(self) -> None:
        facts = [fact for fact in facts_for() if fact.name != "ops1"]
        with self.assertRaises(hsv.HostSecretError) as caught:
            hsv.checked_facts(facts, phs.RELEASE_HOSTS)
        self.assertIn("ops1", str(caught.exception))

    def test_the_checked_set_is_exactly_the_release_hosts(self) -> None:
        checked = hsv.checked_facts(facts_for(), phs.RELEASE_HOSTS)
        self.assertEqual({fact.name for fact in checked}, set(phs.RELEASE_HOSTS))


class CheckFileHygiene(unittest.TestCase):
    def test_a_check_file_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            folder = Path(raw)
            phs.write_private_file(folder, "known_hosts_0", "10.0.0.1 ssh-ed25519 AAA\n")
            with self.assertRaises(FileExistsError):
                phs.write_private_file(folder, "known_hosts_0", "10.0.0.2 ssh-ed25519 BBB\n")

    def test_the_ssh_argv_never_uses_a_shell_string(self) -> None:
        config = Path(tempfile.gettempdir()) / "config_check"
        argv = phs.ssh_check_argv(config)
        self.assertEqual(argv, ["ssh", "-F", str(config), "target", "true"])
        self.assertTrue(all(isinstance(item, str) for item in argv))


class FactsAreRequired(PublishTestCase):
    def test_without_facts_the_run_is_refused_before_any_check_or_write(self) -> None:
        # Without a facts file there is no address source the releases share, so nothing runs.
        ssh = FakeSsh()
        gh = FakeGh()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            phs.main(["--login", LOGIN, "--via", VIA], ssh=ssh, gh=gh)
        self.assertEqual(ssh.argvs, [])
        self.assertEqual(gh.calls, [])

    def test_each_check_reaches_the_address_the_facts_file_gives(self) -> None:
        ssh = FakeSsh()
        gh = FakeGh()
        code, _, _ = self.run_main(ssh, gh)
        self.assertEqual(code, phs.EXIT_WRITTEN)
        addresses = {fact.address for fact in self.facts}
        self.assertEqual(len(ssh.configs), len(phs.RELEASE_HOSTS))
        for stanzas in ssh.configs:
            self.assertIn(stanzas["target"]["HostName"], addresses)

    def test_a_host_key_that_differs_from_look_known_hosts_refuses_before_any_check(self) -> None:
        tampered = [
            {
                "name": fact.name,
                "address": fact.address,
                "host_key": f"ssh-ed25519 {'A' * 60}" if fact.name == "app1" else fact.host_key,
            }
            for fact in self.facts
        ]
        bad = self.root / "tampered.json"
        bad.write_text(json.dumps(tampered))
        ssh = FakeSsh()
        gh = FakeGh()
        code, _, err = self.run_main(ssh, gh, facts_path=bad)
        self.assertEqual(code, phs.EXIT_LISTS_REFUSED)
        self.assertEqual(ssh.argvs, [])
        self.assertEqual(gh.calls, [])
        self.assertIn("app1", err)
        self.assertNotIn("A" * 60, err)

    def test_a_host_with_no_committed_line_refuses_and_is_named(self) -> None:
        self.write_committed(
            [(fact.name, fact.host_key) for fact in self.facts if fact.name != "dbt1"]
        )
        ssh = FakeSsh()
        gh = FakeGh()
        code, _, err = self.run_main(ssh, gh)
        self.assertEqual(code, phs.EXIT_LISTS_REFUSED)
        self.assertEqual(gh.calls, [])
        self.assertIn("dbt1", err)


class AddressesComeFromASavedKnownHostsFile(PublishTestCase):
    def run_saved(self, lines: Sequence[str]) -> tuple[int, str, FakeSsh, FakeGh]:
        saved = self.root / "saved_known_hosts"
        saved.write_text("".join(f"{line}\n" for line in lines))
        ssh = FakeSsh()
        gh = FakeGh()
        argv = ["--addresses", str(saved), "--login", LOGIN, "--via", VIA]
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = phs.main(argv, ssh=ssh, gh=gh)
        return code, err.getvalue(), ssh, gh

    def saved_lines(self, without: str = "") -> list[str]:
        return [f"{f.address} {f.host_key}" for f in self.facts if f.name != without]

    def refused(self, lines: Sequence[str]) -> str:
        code, err, ssh, gh = self.run_saved(lines)
        self.assertEqual(code, phs.EXIT_LISTS_REFUSED)
        self.assertEqual(ssh.argvs, [])
        self.assertEqual(gh.calls, [])
        return err

    def test_it_writes_what_a_facts_file_writes_and_ignores_other_lines(self) -> None:
        by_facts = FakeGh()
        self.run_main(FakeSsh(), by_facts)
        others = [
            "# a comment",
            "",
            f"10.9.9.9 {key_line('micros1')}",
            f"|1|salt|hash {self.facts[0].host_key}",
            f"@revoked 10.9.9.8 {self.facts[0].host_key}",
        ]
        code, _, ssh, gh = self.run_saved([*others, *reversed(self.saved_lines())])
        self.assertEqual(code, phs.EXIT_WRITTEN)
        self.assertEqual(len(ssh.argvs), len(phs.RELEASE_HOSTS))
        self.assertEqual(gh.calls, by_facts.calls)

    def test_a_host_whose_committed_key_no_line_holds_is_refused_and_named(self) -> None:
        lines = [*self.saved_lines(without="dbt1"), f"10.0.0.99 {key_line('rebuilt')}"]
        err = self.refused(lines)
        self.assertIn("dbt1", err)
        self.assertNotIn("10.0.0.", err)

    def test_a_key_at_two_addresses_is_refused(self) -> None:
        err = self.refused([*self.saved_lines(), f"10.0.0.99 {self.facts[0].host_key}"])
        self.assertIn(self.facts[0].name, err)
        self.assertNotIn("10.0.0.", err)

    def test_an_address_field_that_is_not_one_address_is_refused(self) -> None:
        first = self.facts[0]
        lines = [*self.saved_lines(without=first.name), f"name,10.0.0.99 {first.host_key}"]
        self.assertIn(first.name, self.refused(lines))

    def test_the_two_sources_cannot_both_be_given(self) -> None:
        argv = ["--addresses", "a", "--facts", "b", "--login", LOGIN, "--via", VIA]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            phs.main(argv, ssh=FakeSsh(), gh=FakeGh())


MICROS1_ADDRESS = "10.20.1.202"


class FirstKey(PublishTestCase):
    """--first-key adds micros1, the one host with no committed key, and only with --addresses."""

    def saved_file(self, *extra: str) -> Path:
        saved = self.root / "saved_known_hosts"
        lines = [f"{fact.address} {fact.host_key}" for fact in self.facts]
        saved.write_text("".join(f"{line}\n" for line in [*lines, *extra]))
        return saved

    def micros_line(self) -> str:
        return f"{MICROS1_ADDRESS} {key_line('micros1')}"

    def run_first(
        self,
        saved: Path,
        first: str = f"micros1={MICROS1_ADDRESS}",
        ssh: FakeSsh | None = None,
        gh: FakeGh | None = None,
    ) -> tuple[int, str, str, FakeSsh, FakeGh]:
        ssh = ssh or FakeSsh()
        gh = gh or FakeGh()
        argv = ["--addresses", str(saved), "--login", LOGIN, "--via", VIA, "--first-key", first]
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = phs.main(argv, ssh=ssh, gh=gh)
        return code, out.getvalue(), err.getvalue(), ssh, gh

    def refused(self, saved: Path, first: str = f"micros1={MICROS1_ADDRESS}") -> str:
        code, _, err, ssh, gh = self.run_first(saved, first)
        self.assertEqual(code, phs.EXIT_LISTS_REFUSED)
        self.assertEqual(ssh.argvs, [])
        self.assertEqual(gh.calls, [])
        return err

    def test_micros1_joins_all_three_lists_behind_the_second_hop(self) -> None:
        code, out, _, ssh, gh = self.run_first(self.saved_file(self.micros_line()))
        self.assertEqual(code, phs.EXIT_WRITTEN)
        self.assertEqual(len(ssh.argvs), len(phs.RELEASE_HOSTS) + 1)
        via_micros = [c for c in ssh.configs if c["target"]["HostName"] == MICROS1_ADDRESS]
        self.assertEqual(len(via_micros), 1)
        self.assertEqual(via_micros[0]["target"]["ProxyJump"], "hop-edge1,hop-edget")
        lists: dict[str, str] = {}
        for argv, body in gh.calls:
            lists[argv[3]] = body.decode()
        self.assertEqual(len(lists["SSH_KNOWN_HOSTS"].splitlines()), len(phs.RELEASE_HOSTS) + 1)
        self.assertIn(f"{MICROS1_ADDRESS} {key_line('micros1')}\n", lists["SSH_KNOWN_HOSTS"])
        self.assertIn(f"{LOGIN}@{MICROS1_ADDRESS}\n", lists["SSH_HOSTS"])
        self.assertEqual(
            lists["SSH_JUMP2_HOSTS"].splitlines(),
            [f"{LOGIN}@{address_of(self.facts, name)}" for name in ("appt1", "dbt1")]
            + [f"{LOGIN}@{MICROS1_ADDRESS}"],
        )
        self.assertEqual(
            out.splitlines()[-1],
            f"micros1 {key_line('micros1')}  (public: add to ansible/tools/look_known_hosts)",
        )

    def test_without_the_flag_micros1_stays_out_and_the_lists_are_the_eight(self) -> None:
        saved = self.saved_file(self.micros_line())
        ssh = FakeSsh()
        gh = FakeGh()
        argv = ["--addresses", str(saved), "--login", LOGIN, "--via", VIA]
        with contextlib.redirect_stdout(io.StringIO()):
            code = phs.main(argv, ssh=ssh, gh=gh)
        self.assertEqual(code, phs.EXIT_WRITTEN)
        self.assertEqual(len(ssh.argvs), len(phs.RELEASE_HOSTS))
        known = [body for argv_, body in gh.calls if argv_[3] == "SSH_KNOWN_HOSTS"][0]
        self.assertEqual(len(known.decode().splitlines()), len(phs.RELEASE_HOSTS))

    def test_the_second_hop_names_of_the_required_set_include_micros1(self) -> None:
        required = (*phs.RELEASE_HOSTS, "micros1")
        self.assertEqual(phs.second_hop_names(required), SECOND_HOP_EXPECTED | {"micros1"})
        self.assertEqual(phs.second_hop_names(phs.RELEASE_HOSTS), SECOND_HOP_EXPECTED)

    def test_a_failed_live_check_of_micros1_writes_nothing(self) -> None:
        ssh = FakeSsh({MICROS1_ADDRESS: REFUSED})
        gh = FakeGh()
        code, _, _, ssh, gh = self.run_first(self.saved_file(self.micros_line()), ssh=ssh, gh=gh)
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        self.assertEqual(gh.calls, [])

    def test_a_micros1_hop_refusal_is_not_a_pass(self) -> None:
        ssh = FakeSsh({MICROS1_ADDRESS: HOP_REFUSED})
        code, _, _, _, gh = self.run_first(self.saved_file(self.micros_line()), ssh=ssh)
        self.assertEqual(code, phs.EXIT_HOST_CHECK)
        self.assertEqual(gh.calls, [])

    def test_no_line_at_the_address_is_refused_and_named(self) -> None:
        self.assertIn("micros1", self.refused(self.saved_file()))

    def test_two_differing_keys_at_the_address_are_refused(self) -> None:
        other = f"{MICROS1_ADDRESS} {key_line('other')}"
        self.assertIn("micros1", self.refused(self.saved_file(self.micros_line(), other)))

    def test_a_name_outside_the_closed_set_is_refused(self) -> None:
        saved = self.saved_file(self.micros_line())
        self.assertNotIn(MICROS1_ADDRESS, self.refused(saved, f"app1={MICROS1_ADDRESS}"))

    def test_a_name_with_a_committed_key_is_refused(self) -> None:
        self.write_committed(
            [(fact.name, fact.host_key) for fact in self.facts] + [("micros1", key_line("micros1"))]
        )
        self.assertIn("micros1", self.refused(self.saved_file(self.micros_line())))

    def test_a_first_key_without_an_address_is_refused(self) -> None:
        err = self.refused(self.saved_file(self.micros_line()), "micros1")
        self.assertIn("--first-key names no host", err)

    def test_first_key_without_addresses_is_a_usage_error(self) -> None:
        argv = ["--facts", str(self.facts_path), "--login", LOGIN, "--via", VIA]
        argv += ["--first-key", f"micros1={MICROS1_ADDRESS}"]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            phs.main(argv, ssh=FakeSsh(), gh=FakeGh())

    def test_the_first_key_fact_refuses_a_key_of_another_host(self) -> None:
        committed = self.known_path.read_text()
        saved = f"{MICROS1_ADDRESS} {self.facts[0].host_key}\n"
        with self.assertRaises(hsv.HostSecretError) as caught:
            hsv.first_key_fact(saved, committed, "micros1", MICROS1_ADDRESS, self.facts)
        self.assertIn("another host", str(caught.exception))

    def test_the_first_key_fact_refuses_an_address_of_another_host(self) -> None:
        committed = self.known_path.read_text()
        saved = f"{self.facts[0].address} {key_line('micros1')}\n"
        with self.assertRaises(hsv.HostSecretError) as caught:
            hsv.first_key_fact(saved, committed, "micros1", self.facts[0].address, self.facts)
        self.assertIn("belongs to another host", str(caught.exception))

    def test_the_first_key_fact_refuses_a_malformed_key(self) -> None:
        committed = self.known_path.read_text()
        saved = f"{MICROS1_ADDRESS} ssh-ed25519 AAAA\n"
        with self.assertRaises(hsv.HostSecretError):
            hsv.first_key_fact(saved, committed, "micros1", MICROS1_ADDRESS, self.facts)


if __name__ == "__main__":
    unittest.main()
