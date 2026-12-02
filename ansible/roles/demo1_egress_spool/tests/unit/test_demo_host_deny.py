"""The host deny program: it refuses GitHub and the registry, and nothing else, in both families.

The host is a fake. It keeps a filter table per family (the OUTPUT chain and the program's chain),
applies a `*filter` ruleset the way `iptables-restore --noflush` does (a declared chain is
emptied, no other chain is touched) and answers `getent ahosts` from a table a test sets. The
real iptables is the Molecule scenario's, which also connects to an address in a refused block.
"""

from __future__ import annotations

import contextlib
import io
import unittest

import demo_host_deny as deny
from demo_host_deny import CHAIN, Host, Result

OK_RESULT = Result(0, "", "")


class FakeError(Exception):
    """The program asked the fake something the fake does not model."""

    def __init__(self, what: object) -> None:
        """Name what was asked."""
        super().__init__(f"the fake does not know {what!r}")


class FakeHost:
    """A machine with an OUTPUT chain and the program's chain in each family."""

    def __init__(self, name: str = "demo1", dns: dict[str, tuple[str, ...]] | None = None) -> None:
        """Start with an empty chain, a bare OUTPUT chain and the given name table."""
        self.name = name
        self.dns = dns or {}
        self.output: dict[str, list[str]] = {"iptables": ["-j OTHER"], "ip6tables": ["-j OTHER"]}
        self.chain: dict[str, list[str] | None] = {"iptables": None, "ip6tables": None}
        self.commands: list[tuple[str, ...]] = []

    def hostname(self) -> str:
        """Return the fake host's name."""
        return self.name

    def run(
        self, argv: tuple[str, ...], stdin: str | None = None, timeout: int = deny.TIMEOUT
    ) -> Result:  # noqa: ARG002
        """Answer one command the way the real tools do, for the ones the program uses.

        Raises:
            FakeError: for a command the program does not use.
        """
        self.commands.append(argv)
        if argv[0] == "getent":
            addresses = self.dns.get(argv[2])
            if addresses is None:
                return Result(2, "", "")
            return Result(0, "".join(f"{a} STREAM {argv[2]}\n" for a in addresses), "")
        tool = argv[0].removesuffix("-restore")
        if argv[0].endswith("-restore"):
            return self.restore(tool, stdin or "")
        verb = argv[3]
        if verb == "-C":
            return OK_RESULT if f"-j {CHAIN}" in self.output[tool] else Result(1, "", "no")
        if verb == "-D":
            self.output[tool].remove(f"-j {CHAIN}")
            return OK_RESULT
        if verb == "-I":
            self.output[tool].insert(0, f"-j {CHAIN}")
            return OK_RESULT
        if verb == "-S" and argv[4] == "OUTPUT":
            lines = ["-P OUTPUT ACCEPT", *(f"-A OUTPUT {rule}" for rule in self.output[tool])]
            return Result(0, "\n".join(lines) + "\n", "")
        if verb == "-S" and argv[4] == CHAIN:
            rules = self.chain[tool]
            if rules is None:
                return Result(1, "", "No chain/target/match by that name.")
            return Result(0, "\n".join([f"-N {CHAIN}", *rules]) + "\n", "")
        raise FakeError(argv)

    def restore(self, tool: str, text: str) -> Result:
        """Apply a ruleset: a declared chain is emptied, then its rules are appended.

        Raises:
            FakeError: for a line the program does not write.
        """
        for line in text.splitlines():
            if line.startswith(f":{CHAIN} "):
                self.chain[tool] = []
            elif line.startswith(f"-A {CHAIN} "):
                self.chain[tool] = [
                    *(self.chain[tool] or []),
                    f"{line} --reject-with icmp-port-unreachable",
                ]
            elif line not in {"*filter", deny.ruleset(()).split()[-1], ""}:
                raise FakeError(line)
        return OK_RESULT

    def denied(self, tool: str) -> list[str]:
        """Return the destinations the chain refuses in one family."""
        return [rule.split()[3] for rule in self.chain[tool] or []]


def run_main(host: Host, command: str) -> tuple[int, str, str]:
    """Run the program's entry point and return its status and what it printed."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = deny.main(["demo_host_deny", command], host)
    return status, out.getvalue(), err.getvalue()


GHCR = "20.26.156.211"
V6_RAW = "2606:50c0:8000::154"


def dns() -> dict[str, tuple[str, ...]]:
    """Names the way the internet answers them today: one outside the blocks, several inside."""
    return {
        "ghcr.io": (GHCR,),
        "raw.githubusercontent.com": ("185.199.108.133", V6_RAW),
        "github.com": ("20.26.68.64",),
    }


class LoadTests(unittest.TestCase):
    """What a load leaves in each family."""

    def test_the_static_blocks_and_each_resolved_address_are_refused_in_both_families(self) -> None:
        """GitHub's own blocks, the address ghcr.io sits on, and nothing else."""
        host = FakeHost(dns=dns())
        status, _, _ = run_main(host, "load")
        self.assertEqual(status, 0)
        v4 = host.denied("iptables")
        self.assertEqual(v4[: len(deny.BLOCKS_V4)], list(deny.BLOCKS_V4))
        self.assertEqual(
            sorted(v4[len(deny.BLOCKS_V4) :]), sorted(["20.26.156.211/32", "20.26.68.64/32"])
        )
        v6 = host.denied("ip6tables")
        self.assertEqual(
            v6, list(deny.BLOCKS_V6), "an address inside a static block is not listed again"
        )

    def test_the_blocks_are_the_ones_github_owns(self) -> None:
        """Written out here, not read from the program, so a dropped block is a failure."""
        self.assertEqual(
            deny.BLOCKS_V4,
            ("140.82.112.0/20", "143.55.64.0/20", "185.199.108.0/22", "192.30.252.0/22"),
        )
        self.assertEqual(deny.BLOCKS_V6, ("2606:50c0::/32", "2a0a:a440::/29"))
        for name in ("ghcr.io", "raw.githubusercontent.com", "github.com"):
            self.assertIn(name, deny.NAMES)

    def test_the_jump_is_the_first_rule_of_output_in_both_families(self) -> None:
        """An accept ahead of the jump would outrank it."""
        host = FakeHost(dns=dns())
        run_main(host, "load")
        for tool in ("iptables", "ip6tables"):
            self.assertEqual(host.output[tool], [f"-j {CHAIN}", "-j OTHER"])

    def test_an_address_that_is_not_global_is_never_refused(self) -> None:
        """A name pointed at the loopback or a private address must not cut the host off itself."""
        host = FakeHost(dns={"ghcr.io": ("127.0.0.1", "10.0.0.5", "::1", "fe80::1", GHCR)})
        run_main(host, "load")
        self.assertEqual(host.denied("iptables")[len(deny.BLOCKS_V4) :], ["20.26.156.211/32"])
        self.assertEqual(host.denied("ip6tables"), list(deny.BLOCKS_V6))

    def test_a_name_that_does_not_resolve_leaves_the_static_blocks_in_force(self) -> None:
        """DNS down must not leave the host open to the blocks GitHub owns."""
        host = FakeHost(dns={})
        status, out, _ = run_main(host, "load")
        self.assertEqual(status, 0)
        self.assertEqual(host.denied("iptables"), list(deny.BLOCKS_V4))
        self.assertIn("did not resolve", out)

    def test_a_second_load_changes_nothing(self) -> None:
        """The same table and one jump, however many times it runs."""
        host = FakeHost(dns=dns())
        run_main(host, "load")
        first = (
            {k: list(v or []) for k, v in host.chain.items()},
            {k: list(v) for k, v in host.output.items()},
        )
        run_main(host, "load")
        self.assertEqual(first, ({k: list(v or []) for k, v in host.chain.items()}, host.output))

    def test_a_jump_that_has_been_moved_down_is_put_back_first(self) -> None:
        """Another tool inserting above it must not leave the chain unread."""
        host = FakeHost(dns=dns())
        run_main(host, "load")
        host.output["iptables"] = ["-j OTHER", f"-j {CHAIN}"]
        run_main(host, "load")
        self.assertEqual(host.output["iptables"], [f"-j {CHAIN}", "-j OTHER"])

    def test_a_host_that_is_not_the_demo_host_is_refused_before_anything_runs(self) -> None:
        """The rule set belongs on demo1 only."""
        host = FakeHost(name="edge1", dns=dns())
        status, _, err = run_main(host, "load")
        self.assertEqual(status, 1)
        self.assertIn("demo host only", err)
        self.assertEqual(host.commands, [])

    def test_an_unknown_command_is_a_usage_error(self) -> None:
        """Only load and check exist."""
        self.assertEqual(run_main(FakeHost(), "flush")[0], 2)


class CheckTests(unittest.TestCase):
    """What the read-back accepts and what it names."""

    def loaded(self) -> FakeHost:
        """A host the program has loaded."""
        host = FakeHost(dns=dns())
        run_main(host, "load")
        return host

    def test_a_loaded_host_passes(self) -> None:
        """The control: every case below changes one thing in this state."""
        self.assertEqual(run_main(self.loaded(), "check")[0], 0)

    def test_an_address_the_dns_added_or_took_away_does_not_matter(self) -> None:
        """Resolved addresses move; the check holds the static blocks."""
        host = self.loaded()
        chain = host.chain["iptables"] or []
        chain.append(f"-A {CHAIN} -d 198.51.100.7/32 -j REJECT --reject-with icmp-port-unreachable")
        self.assertEqual(run_main(host, "check")[0], 0)
        host.chain["iptables"] = chain[: len(deny.BLOCKS_V4)]
        self.assertEqual(run_main(host, "check")[0], 0)

    def test_a_missing_chain_is_named(self) -> None:
        """No chain in one family."""
        host = self.loaded()
        host.chain["ip6tables"] = None
        status, out, _ = run_main(host, "check")
        self.assertEqual(status, 1)
        self.assertIn(f"ip6tables: no chain {CHAIN}", out)

    def test_a_missing_block_is_named(self) -> None:
        """A block taken out leaves the host able to reach it."""
        host = self.loaded()
        chain = host.chain["iptables"] or []
        host.chain["iptables"] = [rule for rule in chain if "185.199.108.0/22" not in rule]
        status, out, _ = run_main(host, "check")
        self.assertEqual(status, 1)
        self.assertIn("does not refuse 185.199.108.0/22", out)

    def test_a_rule_that_accepts_is_named(self) -> None:
        """Nothing but REJECT of a destination may be in the chain."""
        host = self.loaded()
        chain = host.chain["iptables"] or []
        chain.insert(0, f"-A {CHAIN} -d 140.82.112.0/20 -j ACCEPT")
        status, out, _ = run_main(host, "check")
        self.assertEqual(status, 1)
        self.assertIn("is not a REJECT of a destination", out)

    def test_a_jump_that_is_not_first_is_named(self) -> None:
        """An earlier rule can accept what the chain would refuse."""
        host = self.loaded()
        host.output["iptables"] = ["-j OTHER", f"-j {CHAIN}"]
        status, out, _ = run_main(host, "check")
        self.assertEqual(status, 1)
        self.assertIn("is not the jump", out)

    def test_a_missing_jump_is_named(self) -> None:
        """A chain nothing jumps to refuses nothing."""
        host = self.loaded()
        host.output["ip6tables"] = ["-j OTHER"]
        status, out, _ = run_main(host, "check")
        self.assertEqual(status, 1)
        self.assertIn("ip6tables: the first rule of OUTPUT", out)


if __name__ == "__main__":
    unittest.main()
