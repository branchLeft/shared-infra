#!/usr/bin/env python3
"""The runbooks' `rsync` commands must not carry workstation permissions onto a host.
A plain `rsync -av` copies the workstation modes and uid/gid, so this test asserts the command shape.
The reasoning is in test_runbook_rsync_commands.md.
"""

import json
import pathlib
import re
import unittest

HETZNER = pathlib.Path(__file__).resolve().parent.parent
ROOT = HETZNER.parent

# Set modes on the receiving side instead of copying them. `u=rwX,go=rX` gives
# 0644 for files and 0755 for directories; `X` is "execute only where it is
# already set, or on a directory".
REQUIRED_FLAGS = ("--no-owner", "--no-group", "--chmod=u=rwX,go=rX")

# A fenced command may be wrapped over several lines with trailing backslashes.
RSYNC_COMMAND = re.compile(r"^rsync .*?(?:\\\n.*?)*$", re.MULTILINE)

# The placeholder check and the literal check are separate properties: a
# committed file must not carry a concrete address, and a pasteable command
# must not carry an unsubstituted placeholder. Scope and exclusions are in
# test_runbook_rsync_commands.md beside this file.
COMMAND_FENCE_LANGS = {"bash"}
FENCE_LANG = re.compile(r"^```([a-zA-Z0-9_-]*)\s*$")
PLACEHOLDER = re.compile(r"<[^<>\n]+>")
ADDRESS_WORD = re.compile(r"(?:^|[^a-z])(?:ip|ipv4|address|addr)$", re.IGNORECASE)
# Excludes the base address of a CIDR or a `/32` (the lookahead), so this is
# disjoint from anything shaped like a subnet or a single-host mask.
BARE_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b(?!/)")
def _live_zone_a(name: str) -> str:
    """The public A record of `name` in the live zone file: the one home for these literals."""
    zone_file = pathlib.Path(__file__).resolve().parents[2] / "hetzner" / "dns" / "zone.json"
    rrsets = json.loads(zone_file.read_text(encoding="utf-8"))["rrsets"]
    (record,) = [r for r in rrsets if r["name"] == name and r["type"] == "A"]
    (value,) = record["values"]
    return str(value)


# Known literal values a committed file must not carry. Pinning one here is a regression test, not a runbook
# pasted into a terminal, so this stays a separate function and regex rather than folded into the placeholder check.
FIXED_HOST_LITERALS = {
    "edge1": _live_zone_a("@"),
    "edge1 (private)": "10.20.1.10",
    "db1": "10.20.1.20",
    "mx1": _live_zone_a("mx1"),
}
EDGE1_PUBLIC = FIXED_HOST_LITERALS["edge1"]
# The files this check enforces the threaded-value pattern over: an explicit list, not a glob over RUNBOOK-*.md.
# Three sibling runbooks (hetzner/RUNBOOK-existing-stack-migration.md, hetzner/RUNBOOK-new-stack.md,
# mail/RUNBOOK-import-mail-host.md) are mid-fix in other open PRs, and a glob would fail CI on untouched literals.
# A repo-wide sweep is separate work, tracked outside this file.
THREADED_VALUE_RUNBOOKS = (
    HETZNER / "RUNBOOK-provision-host.md",
    HETZNER / "RUNBOOK-edge.md",
    HETZNER / "RUNBOOK-estate-project-move.md",
    HETZNER / "RUNBOOK-monitoring.md",
    ROOT / "README.md",
    ROOT / "RUNBOOK-edge-state-move.md",
    ROOT / "mail" / "RUNBOOK-mx1-prometheus-metrics.md",
    ROOT / "mail" / "RUNBOOK-mx1-provision.md",
)


def runbooks() -> list[pathlib.Path]:
    return sorted(p for p in HETZNER.glob("RUNBOOK-*.md"))


def command_blocks(text: str) -> list[str]:
    """The bodies of every fenced block whose language is a command language
    this repo's runbooks use. An unterminated fence is still scanned — a
    runbook malformed enough to lose its closing fence is exactly when a
    placeholder needs catching most, not a reason to skip it."""
    blocks: list[str] = []
    current: list[str] | None = None
    lang = ""
    for line in text.split("\n"):
        match = FENCE_LANG.match(line)
        if match:
            if current is None:
                lang = match.group(1).lower()
                current = []
            else:
                if lang in COMMAND_FENCE_LANGS:
                    blocks.append("\n".join(current))
                current = None
            continue
        if current is not None:
            current.append(line)
    if current is not None and lang in COMMAND_FENCE_LANGS:
        blocks.append("\n".join(current))
    return blocks


def address_placeholders(block_text: str) -> list[str]:
    """Every unresolved, address-shaped placeholder token in `block_text`, wherever it sits: an assignment value,
    `export`ed, `local`, quoted, or an argument. Hostname and position are not what makes it wrong: it reads as an
    address (`ADDRESS_WORD` matches its trailing word) and nothing has substituted it, for any host or position.
    """
    found = []
    for match in PLACEHOLDER.finditer(block_text):
        token = match.group(0)
        inner = token[1:-1].lower()  # strip the angle brackets before anchoring on the end
        if ADDRESS_WORD.search(inner):
            found.append(token)
    return found


def fixed_host_literals(block_text: str) -> list[str]:
    """Bare IPv4 literals in `block_text` equal to an address pinned in `FIXED_HOST_LITERALS`: the anti-pattern
    the placeholder check exists to catch, committed instead of left unresolved. A threaded `$VARIABLE` never matches;
    the `/32` form in verification blocks is excluded by `BARE_IPV4` itself.
    """
    found = []
    for match in BARE_IPV4.finditer(block_text):
        value = match.group(0)
        if value in FIXED_HOST_LITERALS.values():
            found.append(value)
    return found


def rsync_commands_with_following_context() -> list[tuple[pathlib.Path, str, str]]:
    """Find rsync commands and capture the text that follows them within the same code fence.
    Returns (runbook_path, rsync_command, following_context), the context running to the fence's closing ```.
    Only commands meant to follow this rsync are checked, not others later in the same runbook section.
    """
    found = []
    for runbook in runbooks():
        text = runbook.read_text(encoding="utf-8")
        for match in RSYNC_COMMAND.finditer(text):
            # Get the rsync command
            rsync_cmd = " ".join(match.group(0).replace("\\\n", " ").split())

            # Get text from end of rsync to the closing ``` of the code fence
            start_pos = match.end()
            remaining = text[start_pos:]
            # Find the closing ``` that ends this code fence
            fence_end = re.search(r"\n```", remaining)
            if fence_end:
                context = remaining[:fence_end.start()]
            else:
                # Malformed markdown, but include everything remaining
                context = remaining

            found.append((runbook, rsync_cmd, context))
    return found


def rsync_commands() -> list[tuple[pathlib.Path, str]]:
    """Find rsync commands without context. Reuses rsync_commands_with_following_context
    to avoid duplication."""
    return [(runbook, cmd) for runbook, cmd, _ in rsync_commands_with_following_context()]


class RunbookRsyncCommandTests(unittest.TestCase):
    def test_the_runbooks_and_their_rsync_commands_were_actually_found(self):
        """A regex that matched nothing would pass every assertion below."""
        self.assertTrue(runbooks(), "no RUNBOOK-*.md found")
        self.assertGreaterEqual(len(rsync_commands()), 5)

    def test_every_rsync_sets_modes_on_the_receiving_side(self):
        for runbook, command in rsync_commands():
            with self.subTest(runbook=runbook.name, command=command):
                for flag in REQUIRED_FLAGS:
                    self.assertIn(
                        flag,
                        command,
                        f"{runbook.name}: this rsync would copy the workstation's "
                        f"permissions and uid/gid onto the host. Add {' '.join(REQUIRED_FLAGS)}.",
                    )

    def test_no_rsync_uses_the_rsync_3_chmod_spelling(self):
        """`--chmod=D755,F644` is rsync 3.0 syntax. macOS ships rsync 2.6.9,
        which rejects it outright with `Invalid argument passed to --chmod`, so
        a runbook written that way fails on the workstation it is run from."""
        for runbook, command in rsync_commands():
            with self.subTest(runbook=runbook.name):
                self.assertNotRegex(
                    command,
                    r"--chmod=[DF]\d",
                    f"{runbook.name}: rsync 2.6.9 on macOS rejects the D/F chmod form",
                )

    def test_every_rsync_is_followed_by_chown_root_root(self):
        """Each rsync must be followed by an explicit chown -R root:root to fix
        file ownership on the receiving end. rsync --no-owner --no-group does
        not modify the ownership of files that already exist on the host."""
        for runbook, command, context in rsync_commands_with_following_context():
            with self.subTest(runbook=runbook.name, rsync=command):
                self.assertRegex(
                    context,
                    r"chown\s+-R\s+root:root\s+/opt/branchleft/\S+/?",
                    f"{runbook.name}: this rsync must be followed by a 'chown -R root:root' "
                    f"command to fix file ownership on the receiving end. The rsync command "
                    f"with --no-owner --no-group does not modify existing file ownership.",
                )

    def test_monitoring_chown_is_safe_from_alertmanager_yml_clobber(self):
        """alertmanager.yml must stay owned by uid 65534 (Alertmanager's nobody user): a root-owned 0600 file becomes
        unreadable through a bind mount. A chown -R on /opt/branchleft/monitoring/ is safe only if an rsync --delete
        precedes it (removing alertmanager.yml) or a systemctl restart follows it (ExecStartPre regenerates it).
        """
        text = (HETZNER / "RUNBOOK-monitoring.md").read_text(encoding="utf-8")

        # Find all chown commands targeting /opt/branchleft/monitoring/
        for match in re.finditer(r"chown\s+-R\s+root:root\s+/opt/branchleft/monitoring/?", text):
            chown_pos = match.start()

            # Check backward for a nearby rsync --delete into that directory
            preceding = text[max(0, chown_pos - 1000):chown_pos]
            has_preceding_rsync = bool(
                re.search(r"rsync\s+.*?--delete.*?/opt/branchleft/monitoring/", preceding, re.DOTALL)
            )

            # Check forward for a following systemctl restart
            following = text[match.end():match.end() + 500]
            has_following_restart = bool(
                re.search(r"systemctl\s+restart\s+branchleft-compose@monitoring", following)
            )

            self.assertTrue(
                has_preceding_rsync or has_following_restart,
                f"RUNBOOK-monitoring.md: a 'chown -R root:root /opt/branchleft/monitoring/' at "
                f"position {chown_pos} must be EITHER (1) immediately preceded by an "
                f"'rsync --delete' into that directory (which removes alertmanager.yml before "
                f"chown can touch it), OR (2) followed by 'systemctl restart "
                f"branchleft-compose@monitoring' (which regenerates alertmanager.yml via "
                f"ExecStartPre). Without one or the other, alertmanager.yml could become "
                f"unreadable to Alertmanager and crash the service.",
            )

    def test_the_monitoring_copy_step_says_a_restart_is_mandatory(self):
        """A copy step whose effect depends on a later restart must say so in its body.
        Prometheus and Alertmanager read config only at start, so a copied change needs the restart.
        """
        text = (HETZNER / "RUNBOOK-monitoring.md").read_text(encoding="utf-8")
        match = re.search(
            r"## \d+\. Copy the monitoring stack directory onto the host\n.*?"
            r"(?=\n## \d+\.)",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(
            match, "RUNBOOK-monitoring.md: the monitoring stack's copy step was not found"
        )
        section = match.group(0)
        # Markdown prose wraps at ~80 columns, so a multi-word phrase can carry
        # an internal newline that a plain substring check would miss.
        normalized = " ".join(section.split())

        self.assertIn(
            "systemctl restart branchleft-compose@monitoring",
            normalized,
            "the copy step must name the restart command inline, not only at a later step",
        )
        self.assertRegex(
            normalized,
            r"(?i)changes nothing|is inert|does not deploy",
            "the copy step must say plainly that the copy alone does not deploy the change",
        )
        self.assertIn(
            "--delete",
            section,
            "sanity: expected to find the rsync --delete flag inside the copy step",
        )
        self.assertIn(
            "alertmanager.yml",
            section,
            "the copy step must say where alertmanager.yml comes from, inside the step itself",
        )
        # workspace#2536: the role copies and never deletes, so the --delete window (an
        # un-restarted copy leaving no alertmanager.yml on disk) cannot recur. The guard is the
        # role's invariant now: no deletion, and the restart's ExecStartPre writes the file.
        self.assertIn(
            "never deletes",
            normalized,
            "the copy step must say the role never deletes, so an un-restarted copy cannot "
            "remove alertmanager.yml",
        )
        self.assertIn(
            "ExecStartPre",
            normalized,
            "the copy step must say the restart's ExecStartPre is what writes alertmanager.yml",
        )


class RunbookFixedHostPlaceholderTests(unittest.TestCase):
    """Two checks against the same defect, deliberately not three: a fenced bash command must carry no unresolved
    address placeholder anywhere in the line, whatever host it names, and no specific known address as a committed literal.
    Either silently breaks every command that reaches it; the fix threads the value through a `$VARIABLE`, which trips neither.
    """

    def test_the_threaded_value_runbooks_were_actually_found(self):
        """A list of paths that resolved to nothing would pass every
        assertion below without having scanned a single file."""
        self.assertGreaterEqual(len(THREADED_VALUE_RUNBOOKS), 7)
        for runbook in THREADED_VALUE_RUNBOOKS:
            self.assertTrue(runbook.is_file(), f"missing: {runbook}")

    def test_no_bash_fence_contains_an_address_placeholder_or_a_fixed_host_literal(self):
        violations = []
        for runbook in THREADED_VALUE_RUNBOOKS:
            text = runbook.read_text(encoding="utf-8")
            for block in command_blocks(text):
                for token in address_placeholders(block):
                    violations.append(f"{runbook.name}: unresolved placeholder {token}")
                for literal in fixed_host_literals(block):
                    violations.append(f"{runbook.name}: committed literal address {literal}")
        self.assertEqual(
            violations,
            [],
            "found an unresolved address placeholder or a committed fixed-host "
            "literal address in a fenced bash command block -- thread the value "
            "through a $VARIABLE populated by a lookup instead:\n" + "\n".join(violations),
        )

    # Self-tests: prove the scanner still draws the distinction it exists
    # for, against synthetic input rather than today's tree, so a
    # coincidentally clean tree can't hide a scanner that quietly stopped
    # matching.

    def test_self_scanner_catches_a_placeholder_naming_a_fixed_host(self):
        sample = (
            "Some prose that never mentions a fence.\n\n"
            "```bash\n"
            'JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@<edge1-ipv4>"\n'
            "```\n"
        )
        blocks = command_blocks(sample)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(address_placeholders(blocks[0]), ["<edge1-ipv4>"])

    def test_self_scanner_catches_an_inline_placeholder_naming_no_host(self):
        # The round-3 finding: <host-ipv4> is established vocabulary in this
        # very file (as $HOST_IPV4), inline as an ssh target rather than an
        # assignment's whole value, and names no fixed host by name.
        sample = "```bash\nssh -i ~/.ssh/id_ed25519_hetzner root@<host-ipv4>\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), ["<host-ipv4>"])

    def test_self_scanner_catches_an_export_assignment(self):
        sample = "```bash\nexport HOST_IPV4=<this host's public address>\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), ["<this host's public address>"])

    def test_self_scanner_catches_a_local_assignment(self):
        sample = "```bash\nlocal HOST_IPV4=<this host's public address>\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), ["<this host's public address>"])

    def test_self_scanner_catches_a_quoted_assignment(self):
        # The one the brittle assignment-only regex missed: the apostrophe
        # and spaces in the placeholder text are exactly what would push an
        # author to quote it.
        sample = '```bash\nHOST_IPV4="<this host\'s public address>"\n```\n'
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), ["<this host's public address>"])

    def test_self_scanner_catches_a_placeholder_after_a_line_continuation(self):
        sample = "```bash\nHOST_IPV4=\\\n  <this host's public address>\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), ["<this host's public address>"])

    def test_self_scanner_ignores_the_same_placeholder_mentioned_in_prose(self):
        sample = (
            "`<edge1-ipv4>` is edge1's public address, substitute it below.\n\n"
            "```bash\n"
            'echo "no placeholder in this command"\n'
            "```\n"
        )
        blocks = command_blocks(sample)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(address_placeholders(blocks[0]), [])

    def test_self_scanner_leaves_a_per_invocation_placeholder_alone(self):
        sample = (
            "```bash\n"
            "git clone https://github.com/branchLeft/ghost-tenant-<slug>.git\n"
            "```\n"
        )
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), [])

    def test_self_scanner_leaves_a_bare_per_invocation_assignment_alone(self):
        # <host> is the entire value here, but it is not address-shaped --
        # must not be confused with the HOST_IPV4 regression above.
        sample = "```bash\nHOST=<host>\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), [])

    def test_self_scanner_leaves_a_placeholder_that_is_only_part_of_the_value_alone(self):
        sample = "```bash\nKEY_FILE=~/.ssh/id_ed25519_slot_<stack>\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), [])

    def test_self_scanner_leaves_the_corrected_lookup_form_alone(self):
        # The form this fix actually uses -- <host> is an argument to
        # hcloud, not the assignment's value, and is not itself an address.
        # Must not self-trip.
        sample = (
            "```bash\n"
            "HOST_IPV4=$(hcloud server describe <host> -o json | "
            "python3 -c \"import json, sys; print(json.load(sys.stdin)"
            "['public_net']['ipv4']['ip'])\")\n"
            "```\n"
        )
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), [])

    def test_self_scanner_does_not_scan_a_non_bash_fence(self):
        sample = "```text\nroot@<edge1-ipv4>\n```\n"
        self.assertEqual(command_blocks(sample), [])

    def test_self_scanner_leaves_a_non_address_placeholder_naming_a_fixed_host_alone(self):
        sample = "```bash\nssh -i \"<db1 host key fingerprint>\" root@localhost\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), [])

    def test_self_scanner_leaves_a_resource_id_placeholder_alone(self):
        # <edge1-ipv4-id> is a Hetzner resource id, looked up fresh so a
        # destructive delete never runs against a guess -- ends in "-id",
        # not an address word, so it is not this bug.
        sample = "```bash\nhcloud primary-ip delete <edge1-ipv4-id>\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), [])

    def test_self_scanner_leaves_a_cidr_placeholder_alone(self):
        sample = "```bash\nip route add <subnet-cidr> via <gateway>\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(address_placeholders(blocks[0]), [])

    def test_self_scanner_catches_a_fixed_host_literal_in_a_bash_fence(self):
        sample = (
            "```bash\n"
            f'JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@{EDGE1_PUBLIC}"\n'
            "```\n"
        )
        blocks = command_blocks(sample)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(fixed_host_literals(blocks[0]), [EDGE1_PUBLIC])

    def test_self_scanner_ignores_the_same_literal_mentioned_in_prose(self):
        sample = (
            f"`edge1` is reachable at `{EDGE1_PUBLIC}`.\n\n"
            "```bash\n"
            'echo "no literal in this command"\n'
            "```\n"
        )
        blocks = command_blocks(sample)
        self.assertEqual(len(blocks), 1)
        self.assertEqual(fixed_host_literals(blocks[0]), [])

    def test_self_scanner_ignores_a_threaded_variable_for_the_same_host(self):
        sample = (
            "```bash\n"
            'EDGE1_IPV4=$(hcloud server describe edge1 -o json | python3 -c '
            '"import json, sys; print(json.load(sys.stdin)[\'public_net\'][\'ipv4\'][\'ip\'])")\n'
            'JUMP="ssh -i ~/.ssh/id_ed25519_hetzner -W %h:%p root@$EDGE1_IPV4"\n'
            "```\n"
        )
        blocks = command_blocks(sample)
        self.assertEqual(fixed_host_literals(blocks[0]), [])

    def test_self_scanner_leaves_a_different_hosts_real_address_alone(self):
        # app1's real, current address -- not a fixed host this scanner
        # tracks, and genuinely a different literal from edge1's or db1's.
        sample = "```bash\nssh -i ~/.ssh/id_ed25519_hetzner root@10.20.1.100 'true'\n```\n"
        blocks = command_blocks(sample)
        self.assertEqual(fixed_host_literals(blocks[0]), [])

    def test_self_scanner_leaves_the_verification_slash_32_form_alone(self):
        # iptables -S renders an unmasked -d <addr> back with /32: a verification block reading real remote state,
        # not a connection target pasted in. The drift gate in hetzner/scripts/check-address-plan-drift.py keeps it honest.
        sample = (
            "```bash\n"
            'iptables -t filter -S DOCKER-USER | grep -- "-d 10.20.1.20/32 -j ACCEPT"\n'
            "```\n"
        )
        blocks = command_blocks(sample)
        self.assertEqual(fixed_host_literals(blocks[0]), [])


if __name__ == "__main__":
    unittest.main()
