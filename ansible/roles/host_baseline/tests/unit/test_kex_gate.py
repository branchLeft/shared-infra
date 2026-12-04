"""Unit tests for the key exchange pin: which hosts get it, and what it says.

The decision is a pair of role variables (vars/main.yml) that the tasks read. They are
evaluated here by Ansible's own templar against a package list shaped like the one
package_facts returns, so no host and no container is needed. The role's container test
applies the role for real with the same cases. Each case is red on a role with its control
removed and green on the copy left alone.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import cast

import yaml  # type: ignore[import-untyped]
from ansible.parsing.dataloader import DataLoader  # type: ignore[import-untyped]
from ansible.template import Templar, trust_as_template  # type: ignore[import-untyped]

ROLE = Path(__file__).resolve().parents[2]
VARS = yaml.safe_load((ROLE / "vars" / "main.yml").read_text(encoding="utf-8"))
SSH_TASKS = yaml.safe_load((ROLE / "tasks" / "_ssh.yml").read_text(encoding="utf-8"))
PIN_TASK = "Pin a post-quantum key exchange in its own sshd drop-in"

# `ssh -Q kex` on OpenSSH 10.0 (Debian 13, openssh-server 1:10.0p1-7). The role may name only these.
OPENSSH_10_0_KEX = {
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
}
HYBRIDS = ("mlkem768x25519-sha256", "sntrup761x25519-sha512")


def _evaluate(name: str, openssh: str | None, host: str | None = None) -> str:
    """Return the value of a role variable for a host with this openssh-server and this name.

    `openssh` is the package version, or None for a host that lists no openssh-server. `host`
    is the play's enrolled_host, or None for a run that sets none.
    """
    packages: dict[str, list[dict[str, str]]] = {"bash": [{"version": "5.2.37-2"}]}
    if openssh is not None:
        packages["openssh-server"] = [{"version": openssh}]
    # The role's variables are expressions, and the templar evaluates only the ones it is told to
    # trust, as it does for a variable file the play loads.
    variables: dict[str, object] = {
        key: trust_as_template(value) if isinstance(value, str) else value
        for key, value in VARS.items()
    }
    variables["ansible_facts"] = {"packages": packages}
    if host is not None:
        variables["enrolled_host"] = host
    templar = Templar(loader=DataLoader(), variables=variables)
    return str(templar.template(trust_as_template(VARS[name]))).strip()


def _skip_reason(openssh: str | None, host: str | None = "edge1") -> str:
    return _evaluate("host_baseline_kex_skip_reason", openssh, host)


class WhichHostsGetThePin(unittest.TestCase):
    def test_debian_13_openssh_gets_the_pin(self) -> None:
        self.assertEqual(_skip_reason("1:10.0p1-7+deb13u4"), "")
        self.assertEqual(_evaluate("host_baseline_openssh_server", "1:10.0p1-7+deb13u4"), "10.0")

    def test_the_oldest_openssh_with_the_names_gets_the_pin(self) -> None:
        self.assertEqual(_skip_reason("1:9.9p1-1"), "")

    def test_a_later_two_digit_minor_is_not_read_as_older(self) -> None:
        self.assertEqual(_skip_reason("1:9.10p1-1"), "")
        self.assertEqual(_skip_reason("1:10.3p1-4"), "")

    def test_the_mail_host_is_left_alone_whatever_its_openssh(self) -> None:
        self.assertEqual(_skip_reason("1:10.0p1-7", "mx1"), "excluded host mx1")

    def test_another_named_host_gets_the_pin(self) -> None:
        self.assertEqual(_skip_reason("1:10.0p1-7", "edge1"), "")

    def test_a_run_that_names_no_host_gets_no_pin(self) -> None:
        # Fail closed: with no enrolled_host the mail host cannot be ruled out, so no pin.
        for version in ("1:10.0p1-7", None):
            with self.subTest(version=version):
                self.assertIn("enrolled_host is not set", _skip_reason(version, None))

    def test_an_empty_enrolled_host_gets_no_pin(self) -> None:
        self.assertIn("enrolled_host is not set", _skip_reason("1:10.0p1-7", ""))

    def test_an_older_openssh_is_left_alone(self) -> None:
        for version in ("1:9.2p1-2+deb12u10", "1:9.8p1-1", "1:8.4p1-5"):
            with self.subTest(version=version):
                self.assertIn("is not 9.9 or later", _skip_reason(version))

    def test_a_version_the_role_cannot_read_counts_as_too_old(self) -> None:
        for version in ("garbage", "", "1:10p1-1", None):
            with self.subTest(version=version):
                self.assertIn("is not 9.9 or later", _skip_reason(version))

    def test_the_mail_host_is_named_in_the_exclusion_list(self) -> None:
        self.assertEqual(VARS["host_baseline_kex_excluded_hosts"], ["mx1"])


class WhatThePinSays(unittest.TestCase):
    def test_only_names_openssh_10_0_knows(self) -> None:
        names = VARS["host_baseline_kex_algorithms"]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(set(names) - OPENSSH_10_0_KEX, set())

    def test_a_hybrid_comes_first_and_a_classical_exchange_follows(self) -> None:
        names = VARS["host_baseline_kex_algorithms"]
        self.assertIn(names[0], HYBRIDS)
        self.assertIn("curve25519-sha256", names)
        self.assertIn("diffie-hellman-group14-sha256", names)
        self.assertLess(
            max(names.index(name) for name in HYBRIDS), names.index("curve25519-sha256")
        )

    def test_the_minimum_version_is_the_one_that_introduced_the_first_name(self) -> None:
        self.assertEqual(VARS["host_baseline_kex_min_openssh"], "9.9")


class HowTheTasksUseIt(unittest.TestCase):
    def _task(self, name: str) -> dict[str, object]:
        found = [task for task in SSH_TASKS if task.get("name") == name]
        self.assertEqual(len(found), 1, f"{name!r} is not exactly one task of _ssh.yml")
        return cast("dict[str, object]", found[0])

    def test_the_pin_is_written_only_where_nothing_is_skipped(self) -> None:
        self.assertEqual(self._task(PIN_TASK)["when"], "host_baseline_kex_skip_reason == ''")

    def test_the_pin_is_checked_by_sshd_before_it_lands_and_reloads_sshd(self) -> None:
        task = self._task(PIN_TASK)
        copy = cast("dict[str, str]", task["ansible.builtin.copy"])
        self.assertEqual(copy["validate"], "/usr/sbin/sshd -t -f %s")
        self.assertEqual(task["notify"], "Reload sshd")

    def test_the_pin_has_its_own_file_after_the_key_only_one(self) -> None:
        copy = cast("dict[str, str]", self._task(PIN_TASK)["ansible.builtin.copy"])
        self.assertEqual(copy["dest"], "/etc/ssh/sshd_config.d/02-branchleft-kex.conf")


if __name__ == "__main__":
    unittest.main()
