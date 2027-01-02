"""Read a CODEOWNERS file the way GitHub does, and say who owns a path.

See codeowners_match.comments.md, block 1.
"""

from __future__ import annotations

import argparse
import functools
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

import pathspec

ROOT = Path(__file__).resolve().parents[2]
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
OWNER = "@branchLeft/branchleft-admin"

Rule = tuple[str, list[str]]


class Sample(NamedTuple):
    """One path, the class of change it stands for, and whether the owner must own it."""

    path: str
    klass: str
    owned: bool


def parse_rules(text: str) -> list[Rule]:
    """Return each line of a CODEOWNERS file as its pattern and its owners, in file order."""
    rules: list[Rule] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pattern, *owners = line.split()
        rules.append((pattern, owners))
    return rules


@functools.cache
def _spec(pattern: str) -> pathspec.GitIgnoreSpec:
    return pathspec.GitIgnoreSpec.from_lines([pattern])


def owners_of(path: str, rules: list[Rule]) -> list[str]:
    """Return the owners of ``path``: those of the last rule that matches it, or none."""
    owners: list[str] = []
    for pattern, rule_owners in rules:
        if _spec(pattern).match_file(path):
            owners = rule_owners
    return owners


# What the owner keeps (owned) and what merges on the reviewer App's approval (released). Each
# kept class has a path here, and so has the released side, so that a matcher or a file that
# called everything owned, or nothing, is seen. Paths that name a file the repository does not
# hold yet are in PENDING.
SAMPLES: tuple[Sample, ...] = (
    # GitHub workflows, actions, scripts and settings, and the review rule itself.
    Sample(".github/CODEOWNERS", "rule: the review rule itself", True),
    Sample(".github/workflows/ci.yml", "github: a workflow with required checks", True),
    Sample(".github/workflows/standards.yml", "rule: the required Standards gates", True),
    Sample(".github/workflows/docs-lint.yml", "rule: the required docs-lint", True),
    Sample(".github/actions/ci-skip/action.yml", "github: an action", True),
    Sample(".github/workflows/ghost-pin-lag.yml", "released: an ordinary workflow", False),
    Sample(".github/workflows/release.yml", "github: a secret-bearing workflow", True),
    Sample(".github/workflows/ansible.yml", "released: an ordinary workflow", False),
    Sample(".github/workflows/ansible-step.yml", "github: calls a secret-bearing workflow", True),
    Sample(".github/scripts/secret_alert_pager.py", "github: a script", True),
    Sample(".github/scripts/test_secret_alert_pager.py", "github: a script test", True),
    # Scan and standards exemptions.
    Sample(".image-scan-exemptions.json", "scan: an exemption file", True),
    Sample(".docs-lint.mode", "scan: the docs-lint setting", True),
    Sample(".standards.mode", "scan: the standards mode", True),
    # Agent instructions.
    Sample("CLAUDE.md", "agent: the repository's instructions", True),
    Sample("ansible/roles/x/CLAUDE.md", "agent: instructions at any depth", True),
    Sample(".claude/.gitignore", "agent: the agent hook directory", True),
    # Trust roots: what decides what is trusted or deployed with no later check.
    Sample("ansible/trust/mx1.yml", "trust: a pull signer allowlist", True),
    Sample("ansible/playbooks/includes/require_signers.yml", "trust: the signer include", True),
    Sample("ansible/roles/deploy_verifier/files/trusted_root.jsonl", "trust: verifier root", True),
    Sample(
        "ansible/roles/deploy_verifier/files/branchleft-verify-image.py",
        "trust: the verifier",
        True,
    ),
    # The never-list: DNS and mail (all of /mail/, and the mx1 playbook and variables).
    Sample("hetzner/dns/zone.json", "trust: DNS records", True),
    Sample("hetzner/dns/zonecheck.py", "never: the DNS checker", True),
    Sample("mail/index.ts", "never: the mail stack program", True),
    Sample("mail/provision/provision_mailboxes.py", "never: a program run on mx1", True),
    Sample("mail/package.json", "never: a non-Markdown file under mail", True),
    Sample("ansible/playbooks/mx1.yml", "never: the mx1 playbook", True),
    Sample("ansible/owner_vars/mx1.yml", "never: the mx1 variables, should the file be made", True),
    # The lock-out and data roles: a host or a database the owner could be locked out of or lose.
    Sample("ansible/roles/ci_jump/tasks/main.yml", "lockout: ssh key options", True),
    Sample("ansible/roles/pull_trigger/tasks/main.yml", "lockout: a pull role", True),
    Sample("ansible/roles/backup_worker/defaults/main.yml", "released: backup settings", False),
    Sample(
        "ansible/roles/backup_worker/templates/backup-worker-recipients.j2",
        "trust: backup encryption keys",
        True,
    ),
    Sample("ansible/roles/backup_worker/tasks/main.yml", "trust: writes secret files", True),
    Sample("ansible/roles/backup_worker/vars/main.yml", "trust: secret file modes", True),
    Sample("ansible/roles/host_baseline/tasks/_ssh.yml", "lockout: sshd", True),
    Sample(
        "ansible/roles/host_baseline/tasks/_docker.yml",
        "trust: docker apt key install and digest refusal",
        True,
    ),
    Sample("ansible/roles/host_baseline/files/docker.asc", "trust: docker apt signing key", True),
    Sample(
        "ansible/roles/host_baseline/templates/journald-retention.conf.j2",
        "released: journal retention",
        False,
    ),
    Sample(
        "ansible/roles/deploy_tooling/molecule/default/verify.yml",
        "released: a molecule test leg",
        False,
    ),
    Sample("ansible/checks/test_release_gate.py", "checks: a release gate's own test", True),
    Sample("mail/mta-sts/test_mta_sts.py", "released: a unit test of the mail module", False),
    Sample(
        "mail/provision/test_check_dkim_signature_scope.py", "checks: a mail guard's own test", True
    ),
    Sample(
        "ansible/roles/ci_step_login/tasks/_sudoers.yml",
        "lockout: the step account's sudoers",
        True,
    ),
    Sample("ansible/owner_vars/ops1.yml", "trust: the ops1 owner-supplied values", True),
    Sample("ansible/checks/release_record.py", "released: release bookkeeping", False),
    Sample("ansible/roles/host_baseline/tasks/_updates_fail2ban.yml", "lockout: fail2ban", True),
    Sample("ansible/roles/ci_jump/molecule/default/verify.yml", "released: a role test leg", False),
    Sample(
        "ansible/roles/ci_step_login/molecule/default/verify.yml", "released: a test leg", False
    ),
    Sample(
        "ansible/roles/backup_restore/templates/state-copy.env.j2", "trust: state-copy keys", True
    ),
    Sample(
        "ansible/roles/backup_restore/templates/restore-drill.env.j2",
        "trust: the drill's key",
        True,
    ),
    Sample("ansible/roles/host_baseline/files/20auto-upgrades", "lockout: security updates", True),
    Sample(
        ".github/scripts/test_copy_secrets_to_environments.py", "checks: the secret map's pin", True
    ),
    Sample("hetzner/dns/test_zonecheck.py", "checks: a zone refusal", True),
    Sample(
        "ansible/roles/deploy_tooling/tests/unit/test_app1_policy_unchanged.py",
        "checks: the firewall pin",
        True,
    ),
    # Human-facing documents and the owner's words.
    Sample("README.md", "doc: the readme", True),
    Sample("LICENSE", "doc: the licence", True),
    Sample("hetzner-host/LICENSE", "doc: a licence", True),
    Sample("hetzner/edge/publicpress/index.html", "doc: the launch page", True),
    # The release programs in ansible/checks: the whole directory is the owner's.
    Sample("ansible/checks/test_codeowners.py", "checks: the review rule's proof", True),
    Sample("ansible/checks/codeowners_match.py", "checks: the review rule's matcher", True),
    Sample("ansible/checks/check_delivery.py", "checks: a release gate check", True),
    Sample("ansible/checks/risk_class.json", "checks: the list of what is never returned", True),
    Sample("ansible/checks/host_roles/edge1.yml", "checks: a host's role allowlist", True),
    # Released: lint, format, type and test configuration, floors, gate scripts and their tests,
    # guard tests, allowlists that CI checks, and application and infrastructure source.
    Sample("ansible/checks/README.md", "released: a document in the checks directory", False),
    Sample("ansible/harness/run_harness.py", "released: the Ansible harness", False),
    Sample("scripts/assert-no-hetzner-deletes.py", "released: the delete guard", False),
    Sample("hetzner/scripts/check-crowdsec-hub-pin.py", "released: a gate script", False),
    Sample("hetzner/provision/test_suite_size.py", "released: the suite-size floor", False),
    Sample("hetzner/estate.guard.test.ts", "released: a Pulumi guard test", False),
    Sample("hetzner/projectGuard.ts", "released: the project guard", False),
    Sample("ovh/copy2/configGuard.test.ts", "released: a config guard test", False),
    Sample(".pre-commit-config.yaml", "released: the hook set", False),
    Sample(".ansible-lint", "released: a lint setting", False),
    Sample(".yamllint", "released: a lint setting", False),
    Sample(".prettierignore", "released: a format exclusion", False),
    Sample("ansible/pyproject.toml", "released: lint and type settings", False),
    Sample("tools/floors.tsv", "released: the floors file", False),
    Sample(".github/dependabot.yml", "released: update settings", False),
    Sample(".github/workflows/ci.md", "released: a document under .github", False),
    Sample("ansible/trust/README.md", "released: a document in the trust directory", False),
    Sample("hetzner/dns/zonecheck.md", "released: a document in the DNS directory", False),
    Sample("mail/provision/configure_stalwart.md", "released: a mail document", False),
    Sample("mail/RUNBOOK-mx1-reboot.md", "released: a mail runbook", False),
    Sample("mail/a/b/c/anything.md", "released: Markdown at any depth under mail", False),
    Sample("sites/sites.ts", "released: the hostname registry", False),
    Sample("hetzner/edge/render.ts", "released: the edge renderer", False),
    Sample("hetzner/edge/render.test.ts", "released: the test that holds the Caddyfile", False),
    Sample("hetzner/edge/stack/caddy/Caddyfile", "released: the committed Caddyfile", False),
    Sample("hetzner/estate.ts", "released: a Pulumi program", False),
    Sample("hetzner-host/firewalls.ts", "released: the firewall", False),
    Sample("hetzner/Pulumi.production.yaml", "released: a stack file", False),
    Sample("hetzner/package.json", "released: a package manifest", False),
    Sample("ovh/copy2/stack.ts", "released: object storage", False),
    Sample("ansible/inventories/production/hosts.yml", "released: the host inventory", False),
    Sample("ansible/owner_vars/edge1.yml", "trust: owner-supplied host values", True),
    Sample("ansible/roles/ci_login/tasks/_sudoers.yml", "released: sudoers", False),
    Sample("hetzner/provision/branchleft_deploy.py", "released: the deploy account command", False),
    Sample("hetzner/control-plane/stack/postgres/pg_hba.conf", "released: database access", False),
    Sample("ansible/playbooks/edge1.yml", "released: a host playbook", False),
    Sample("ansible/library/x.py", "released: a loader directory", False),
    Sample("ansible/roles/ci_jump/README.md", "released: an engineering document", False),
    Sample("ansible/checks/README.md", "released: a document in a gate directory", False),
    Sample("pnpm-lock.yaml", "released: a lockfile", False),
    Sample("hetzner/pnpm-lock.yaml", "released: a lockfile", False),
    Sample("ansible/requirements.txt", "released: a hash-locked pin", False),
    Sample("hetzner/scripts/probe-object-storage.py", "released: a probe", False),
)

# Samples that stand for a file the repository does not hold, so they are not looked up on disk.
PENDING: frozenset[str] = frozenset(
    {
        "ansible/library/x.py",
        "ansible/roles/x/CLAUDE.md",
        "hetzner/edge/publicpress/index.html",
        "mail/a/b/c/anything.md",
    }
)


def mismatches(rules: list[Rule], samples: Sequence[Sample] = SAMPLES) -> list[Sample]:
    """Return the samples for which ``rules`` give a different answer than the table."""
    return [s for s in samples if (owners_of(s.path, rules) == [OWNER]) != s.owned]


def patterns(rules: list[Rule]) -> tuple[str, ...]:
    """Return the patterns of ``rules`` in file order."""
    return tuple(pattern for pattern, _ in rules)


def owner_changes(
    old: list[Rule], new: list[Rule], files: Sequence[str]
) -> tuple[list[str], list[str]]:
    """Return the files that lose their owner and the files that gain one going from old to new.

    See codeowners_match.comments.md, block 2.
    """
    lost = [f for f in files if owners_of(f, old) and not owners_of(f, new)]
    gained = [f for f in files if not owners_of(f, old) and owners_of(f, new)]
    return lost, gained


def tracked_files() -> list[str]:
    """Return every file git tracks in this repository."""
    out = subprocess.run(  # noqa: S603
        ["git", "-C", str(ROOT), "ls-files"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line for line in out.splitlines() if line]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0] if __doc__ else None)
    parser.add_argument("--file", type=Path, default=CODEOWNERS, help="the CODEOWNERS file to read")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--tuple", action="store_true", help="print the patterns as a Python tuple")
    mode.add_argument("--tree", action="store_true", help="count the tracked files that are owned")
    mode.add_argument("--path", nargs="+", metavar="PATH", help="print who owns each path")
    mode.add_argument(
        "--against",
        type=Path,
        metavar="OLD",
        help="compare every tracked file's owner with the CODEOWNERS file OLD; exit 1 on a loss",
    )
    args = parser.parse_args(argv)
    rules = parse_rules(args.file.read_text(encoding="utf-8"))
    if args.against:
        old = parse_rules(args.against.read_text(encoding="utf-8"))
        files = tracked_files()
        lost, gained = owner_changes(old, rules, files)
        for path in lost:
            sys.stdout.write(f"LOST   {path}\n")
        for path in gained:
            sys.stdout.write(f"GAINED {path}\n")
        sys.stdout.write(f"files {len(files)} lost {len(lost)} gained {len(gained)}\n")
        return 1 if lost else 0
    if args.path:
        for path in args.path:
            sys.stdout.write(f"{' '.join(owners_of(path, rules)) or '(no owner)':32} {path}\n")
        return 0
    if args.tuple:
        sys.stdout.write("(\n")
        for pattern in patterns(rules):
            sys.stdout.write(f'    "{pattern}",\n')
        sys.stdout.write(")\n")
        return 0
    if args.tree:
        files = tracked_files()
        owned = sum(1 for path in files if owners_of(path, rules))
        sys.stdout.write(f"files {len(files)} owned {owned}\n")
        return 0
    wrong = set(mismatches(rules))
    for sample in SAMPLES:
        want = "owned" if sample.owned else "released"
        flag = "MISMATCH" if sample in wrong else "ok"
        sys.stdout.write(f"{flag:8} want {want:8} {sample.path}  [{sample.klass}]\n")
    sys.stdout.write(f"{len(SAMPLES) - len(wrong)} of {len(SAMPLES)} samples as required\n")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
