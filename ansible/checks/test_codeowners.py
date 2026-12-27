"""Tests that the owner's paths are the owner's in CODEOWNERS, and nothing else is.

See test_codeowners.comments.md, block 1.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

from codeowners_match import (
    CODEOWNERS,
    OWNER,
    PENDING,
    ROOT,
    SAMPLES,
    mismatches,
    owner_changes,
    owners_of,
    parse_rules,
)

# The lines of branchLeft/standards templates/codeowners at the tag the Standards job is pinned
# to (.github/workflows/standards.yml). SYNC-1 requires them, unchanged and in order, as the
# final lines of CODEOWNERS. A pin bump to a tag whose template differs changes this list too.
STANDARDS_TEMPLATE = [
    ("/.standardsignore", [OWNER]),
    ("/.standards.mode", [OWNER]),
    ("/.docs-lint*", [OWNER]),
    ("/.standards-db-tooling", [OWNER]),
    ("/.github/CODEOWNERS", [OWNER]),
    ("/.github/workflows/standards.yml", [OWNER]),
    ("/.github/workflows/docs-lint.yml", [OWNER]),
]

# Paths that must be the owner's, by class. Each is a file in the repository unless
# STANDS_FOR_MORE names it.
# The secret-bearing workflows and scripts (kind K4, and K5 for the gate runners).
GITHUB_PATHS = [
    ".github/CODEOWNERS",
    ".github/workflows/ansible.yml",
    ".github/workflows/ansible-step.yml",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    ".github/workflows/standards.yml",
    ".github/workflows/docs-lint.yml",
    ".github/scripts/copy-secrets-requirements.txt",
    ".github/scripts/copy_secrets_to_environments.py",
    ".github/scripts/release_failure_page.py",
    ".github/scripts/secret_alert_pager.py",
]

# Ordinary CI: no secret, environment, write grant, privileged trigger, secret-bearing callee or
# refusing gate over the owner's paths. New files of this kind need no line anywhere.
ORDINARY_GITHUB_PATHS = [
    ".github/actions/ansible-venv/action.yml",
    ".github/actions/ci-skip/action.yml",
    ".github/actions/a_new_action/action.yml",
    ".github/scripts/test_release_failure_page.py",
    ".github/scripts/test_secret_alert_pager.py",
    ".github/workflows/a_new_workflow.yml",
    ".github/workflows/ansible-environment-probe.yml",
    ".github/workflows/ansible-offline.yml",
    ".github/workflows/ci-config-validate.yml",
    ".github/workflows/ci-metrics.yml",
    ".github/workflows/copy-secrets-to-environments-ci.yml",
    ".github/workflows/ghost-pin-lag.yml",
    ".github/workflows/host-roundtrip.yml",
    ".github/workflows/verify-package-attestations.yml",
]

AGENT_PATHS = [
    "CLAUDE.md",
    "ansible/roles/a_new_role/CLAUDE.md",
    ".claude/.gitignore",
]

EXEMPTION_PATHS = [
    ".image-scan-exemptions.json",
    ".standardsignore",
    ".standards.mode",
    ".docs-lint.mode",
    ".docs-lintignore",
    ".standards-db-tooling",
]

TRUST_PATHS = [
    "ansible/trust/mx1.yml",
    "ansible/playbooks/includes/require_signers.yml",
    "ansible/roles/deploy_verifier/files/trusted_root.jsonl",
    "ansible/roles/deploy_verifier/files/branchleft-verify-image.py",
]

# The never-list paths the owner keeps: Hetzner DNS and mail (all of /mail/, with the mx1
# playbook and variables). The documents beside them are owned with them.
NEVER_LIST_PATHS = [
    "hetzner/dns/zonecheck.py",
    "mail/index.ts",
    "mail/package.json",
    "mail/.nvmrc",
    "mail/provision/provision_mailboxes.py",
    "mail/provision/provision_sending_domain.py",
    "mail/a_new_program.py",
    "ansible/playbooks/mx1.yml",
    "ansible/owner_vars/mx1.yml",
]

# The lock-out and access roles (kind K3 of CODEOWNERS): a role that can lock the owner out of a
# host or widen what can be reached. Their Markdown and test legs are released.
LOCKOUT_PATHS = [
    "ansible/roles/breakglass_mint_host/tasks/main.yml",
    "ansible/roles/ci_jump/tasks/main.yml",
    "ansible/roles/deploy_tooling/tasks/_watch.yml",
    "ansible/roles/edge_firewall/tasks/main.yml",
    "ansible/roles/egress_nat/tasks/main.yml",
    "ansible/roles/host_baseline/tasks/_ssh.yml",
    "ansible/roles/pull_trigger/tasks/main.yml",
    "ansible/roles/tunnel_account/tasks/db1.yml",
    "ansible/roles/control_plane_db/tasks/_hba.yml",
    "ansible/roles/db1_grants/tasks/_apply.yml",
]

# Tests that hold the only second copy of what they check (kind K5): the secret-to-environment
# map, the digest of the firewall program app1 runs, and the refusals of a bad DNS zone file.
PINNING_TESTS = [
    ".github/scripts/test_copy_secrets_to_environments.py",
    "ansible/roles/deploy_tooling/tests/unit/test_app1_policy_unchanged.py",
    "hetzner/dns/test_acme_hijack.py",
    "hetzner/dns/test_zonecheck.py",
]

# The templates that write secret keys and the state-copy recipient, with the tasks that write
# those files and the variables that set their modes (kind K3).
BACKUP_SECRET_PATHS = [
    "ansible/roles/backup_restore/tasks/main.yml",
    "ansible/roles/backup_restore/templates/restore-drill.env.j2",
    "ansible/roles/backup_restore/templates/state-copy.env.j2",
    "ansible/roles/backup_restore/vars/main.yml",
]

# The DNS trust records: SPF, DKIM, DMARC, MX and address records (kind K3).
DNS_RECORD_PATHS = [
    "hetzner/dns/publicpress.co.uk.json",
    "hetzner/dns/trypublicpress.co.uk.json",
    "hetzner/dns/zone.json",
]

# The service register and its checker: the register's `live` flag is the owner's declaration.
REGISTER_PATHS = [
    "ansible/service_register.yml",
    "ansible/tools/seal_host_value.py",
    "ansible/tools/service_register.py",
]

# Human-facing documents and the owner's words.
DOCUMENT_PATHS = [
    "README.md",
    "LICENSE",
    "hetzner-host/LICENSE",
    "hetzner/edge/publicpress/index.html",
]

# Paths that are not the owner's: lint, format, type and test settings, the floors, the gate
# scripts and their tests, the guard tests, the apply-gate allowlists, and application and
# infrastructure source. CI checks them, and the gated apply stands between a merge and a host.
RELEASED_PATHS = [
    ".github/dependabot.yml",
    ".github/workflows/ci.md",
    "ansible/trust/README.md",
    "hetzner/dns/zonecheck.md",
    "hetzner/dns/RUNBOOK-dns-cutover.md",
    "mail/provision/configure_stalwart.md",
    "mail/RUNBOOK-mx1-reboot.md",
    "mail/a_new_runbook.md",
    ".pre-commit-config.yaml",
    ".prettierignore",
    ".ansible-lint",
    ".yamllint",
    "tools/floors.tsv",
    "ansible/pyproject.toml",
    "ansible/checks/README.md",
    "ansible/harness/run_harness.py",
    "scripts/assert-no-hetzner-deletes.py",
    "scripts/choose-apply-environment.py",
    "hetzner/scripts/check-crowdsec-hub-pin.py",
    "hetzner/scripts/lib/proof_harness.py",
    "hetzner/provision/test_suite_size.py",
    "hetzner/provision/test_counts/test_suite_size.txt",
    "hetzner/estate.guard.test.ts",
    "hetzner/dns.guard.test.ts",
    "hetzner/projectGuard.ts",
    "hetzner/projectGuard.test.ts",
    "ovh/copy2/projectGuard.ts",
    "ovh/copy2/configGuard.ts",
    "ansible/roles/status_page/tests/unit/test_status_page_drop_guard.py",
    "ansible/tools/host_look.py",
    "sites.ts",
    "hetzner/edge/render.ts",
    "hetzner/edge/render.test.ts",
    "hetzner/edge/stack/caddy/Caddyfile",
    "hetzner/edge/validation/Caddyfile.enforcing",
    "hetzner/estate.ts",
    "hetzner/Pulumi.production.yaml",
    "hetzner/package.json",
    "hetzner-host/firewalls.ts",
    "hetzner-host/cloudInit.test.ts",
    "ovh/copy2/stack.ts",
    "ansible/playbooks/edge1.yml",
    "ansible/inventories/production/hosts.yml",
    "ansible/roles/ci_login/tasks/_sudoers.yml",
    "ansible/roles/edge_stack/tasks/main.yml",
    "ansible/roles/deploy_verifier/vars/main.yml",
    "ansible/tools/seed_host_inputs.py",
    "hetzner/provision/branchleft_deploy.py",
    "hetzner/provision/branchleft_promote.py",
    "hetzner/control-plane/stack/postgres/pg_hba.conf",
    "hetzner/estate.test.ts",
    "hetzner/scripts/probe-object-storage.py",
    "hetzner/scripts/check-address-plan-drift.py",
    "ansible/requirements.txt",
    "pnpm-lock.yaml",
    "hetzner/pnpm-lock.yaml",
    "package.json",
    ".npmrc",
]

# Paths named above that the repository does not hold yet.
STANDS_FOR_MORE = {
    "ansible/roles/a_new_role/CLAUDE.md",
    ".standardsignore",
    # Named by the standards floors; a repository that has no floors file yet has none.
    "tools/floors.tsv",
    ".github/workflows/a_new_workflow.yml",
    ".github/actions/a_new_action/action.yml",
    "mail/a_new_program.py",
    "mail/a_new_runbook.md",
    # Named by the owner's lines; the file or directory is not in the repository yet.
    "ansible/owner_vars/mx1.yml",
    "hetzner/edge/publicpress/index.html",
}

# The lock-out and access role directories, each owned whole (kind K3).
LOCKOUT_DIRECTORIES = tuple(
    f"ansible/roles/{role}/"
    for role in (
        "breakglass_mint_host",
        "ci_jump",
        "control_plane_db",
        "db1_grants",
        "deploy_tooling",
        "edge_firewall",
        "egress_nat",
        "pull_trigger",
        "tunnel_account",
    )
)

# The gate programs in ansible/checks (kind K5): owned. Their tests are owned too, except the unit
# tests of helper and bookkeeping code listed here, which are released (a test that pins, baselines
# or refuses a change stays owned). The bookkeeping scripts are released.
RELEASED_CHECK_TESTS = (
    "ansible/checks/test_ci_durations.py",
    "ansible/checks/test_delivery_select.py",
    "ansible/checks/test_release_record.py",
    "ansible/checks/test_shard_results.py",
)
# The ordinary unit tests under /mail/ that are released; the other files under /mail/ are owned.
RELEASED_MAIL_TESTS = (
    "mail/mta-sts/test_mta_sts.py",
    "mail/provision/test_configure_stalwart.py",
    "mail/provision/test_dnsbl_alert_forwarding.py",
    "mail/provision/test_install_local_resolver.py",
    "mail/provision/test_lane_metrics.py",
    "mail/provision/test_list_and_clear_blocked_ips.py",
    "mail/provision/test_provision_collector_submission_credential.py",
    "mail/provision/test_provision_diagnostic_credential.py",
    "mail/provision/test_provision_mailboxes.py",
    "mail/provision/test_provision_sending_domain.py",
    "mail/provision/test_provision_website_submission_credential.py",
    "mail/provision/test_provision_zitadel_submission_credential.py",
    "mail/provision/test_read_sending_state.py",
    "mail/provision/test_render_shim_env.py",
    "mail/provision/test_rotate_admin_credential.py",
    "mail/provision/test_runbook_scp_commands.py",
    "mail/provision/test_shim_compose_healthcheck.py",
    "mail/source-ip-spike/test_run_spike.py",
)
RELEASED_CHECK_FILES = ("daily_red_issue.py", "pip-requirements.txt", "release_record.py")
CHECKS_PATHS = [
    "ansible/checks/test_codeowners.py",
    "ansible/checks/codeowners_match.py",
    "ansible/checks/check_pins.py",
    "ansible/checks/check_delivery.py",
    "ansible/checks/check_enrolment.py",
    "ansible/checks/risk_class.json",
    "ansible/checks/host_roles/edge1.yml",
    "ansible/checks/test_edge_single_home.py",
]

# The directories whose Markdown CODEOWNERS releases again after owning the directory whole.
RELEASED_DIRECTORIES = (
    "ansible/checks/",
    *LOCKOUT_DIRECTORIES,
    "ansible/trust/",
    "hetzner/dns/",
    "mail/",
)

# The directories CODEOWNERS owns whole.
OWNED_DIRECTORIES = (
    ".claude/",
    "ansible/checks/",
    *LOCKOUT_DIRECTORIES,
    "ansible/trust/",
    "hetzner/dns/",
    "hetzner/edge/publicpress/",
    "mail/",
)


def repository_files() -> list[str]:
    """Return every file in the checkout as a repo-relative path, outside .git and node_modules."""
    found: list[str] = []
    for directory, subdirectories, names in os.walk(ROOT):
        subdirectories[:] = [d for d in subdirectories if d not in {".git", "node_modules"}]
        found.extend(Path(directory, name).relative_to(ROOT).as_posix() for name in names)
    return sorted(found)


def blocks_of(text: str) -> list[list[str]]:
    """Return the rows of each block of a CODEOWNERS file, comments and blank lines dropped."""
    blocks: list[list[str]] = [[]]
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            blocks.append([])
        elif not line.startswith("#"):
            blocks[-1].append(line)
    return [b for b in blocks if b]


# What makes a workflow a gate that refuses a change to the owner's paths: it runs the check
# programs (with test_codeowners.py among them) or calls the standards workflows.
GATE_RUN = re.compile(r"run_check_tests\.py|branchLeft/standards/|/docs-lint\.yml@")


def hold_reasons(text: str) -> list[str]:
    """Why a workflow or action file stays owned, read from its own text.

    See test_codeowners.comments.md, block 2.
    """
    out: list[str] = []
    if (
        re.search(r"(?<![\w-])secrets\.(?!GITHUB_TOKEN\b)[A-Za-z_]", text)
        or re.search(r"(?<![\w-])secrets\[", text)
        or re.search(r"\(\s*secrets\s*[),]", text)
        or re.search(r"^\s+secrets:\s*inherit", text, re.M)
        or re.search(r"^ {4}secrets:\s*(\{.*)?$", text, re.M)
    ):
        out.append("secrets")
    if re.search(r"^\s+environment:", text, re.M):
        out.append("environment")
    if re.search(r"^\s+[a-z-]+:\s*write\s*(#.*)?$", text, re.M) or re.search(
        r"permissions:\s*(write-all|\{[^}]*\bwrite\b)", text
    ):
        out.append("write permission")
    if re.search(r"^\s+(-\s+)?(pull_request_target|workflow_run)\s*(:|$)", text, re.M) or re.search(
        r"^on:.*\b(pull_request_target|workflow_run)\b", text, re.M
    ):
        out.append("privileged trigger")
    # A job-level `uses:` calls a reusable workflow. Its secrets and environments are in the
    # callee, which this file cannot show, so every call is held.
    if re.search(r"^ {4}uses:", text, re.M):
        out.append("reusable workflow call")
    for name in re.findall(r"uses:\s*\./\.github/actions/([\w.-]+)", text):
        action = ROOT / ".github" / "actions" / name / "action.yml"
        if action.is_file() and hold_reasons(action.read_text(encoding="utf-8")):
            out.append(f"calls {name}")
    if GATE_RUN.search(text):
        out.append("standards gate")
    return out


def workflow_and_action_files() -> list[Path]:
    files = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
    return files + sorted((ROOT / ".github" / "actions").glob("*/action.y*ml"))


class CodeownersTests(unittest.TestCase):
    """The owner's files are the owner's, and the matcher can tell an owned file from not."""

    def setUp(self) -> None:
        self.rules = parse_rules(CODEOWNERS.read_text(encoding="utf-8"))

    def assert_owned(self, paths: list[str]) -> None:
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual([OWNER], owners_of(path, self.rules))

    def assert_unowned(self, paths: list[str]) -> None:
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual([], owners_of(path, self.rules))

    def test_the_standards_template_lines_are_the_final_lines(self) -> None:
        # SYNC-1: the template's lines, unchanged and in order, end the file. Any line after
        # or between them can take ownership back, because the last matching line wins.
        self.assertEqual(STANDARDS_TEMPLATE, self.rules[-len(STANDARDS_TEMPLATE) :])

    def test_every_sample_gets_the_answer_the_table_requires(self) -> None:
        # The fixed table in codeowners_match.py. The command line prints the same rows for any
        # CODEOWNERS file.
        self.assertEqual([], mismatches(self.rules))

    def test_the_samples_cover_the_owned_and_the_released_classes(self) -> None:
        # A table that lost a class would pass for a file that lost the class's line.
        classes = {sample.klass.split(":")[0] for sample in SAMPLES if sample.owned}
        for kept in ("rule", "github", "scan", "agent", "trust", "never", "doc"):
            self.assertIn(kept, classes)
        self.assertGreaterEqual(sum(1 for sample in SAMPLES if not sample.owned), 20)

    def test_secret_bearing_workflows_and_scripts_are_owned_and_ordinary_ci_is_not(self) -> None:
        self.assert_owned(GITHUB_PATHS)
        self.assert_unowned(ORDINARY_GITHUB_PATHS)

    def test_the_hold_rule_reads_what_it_names(self) -> None:
        cases = {
            "a secret": ("env:\n  T: ${{ secrets.TOKEN }}\n", "secrets"),
            "inherited secrets": ("jobs:\n  a:\n    secrets: inherit\n", "secrets"),
            "a secrets block": ("jobs:\n  a:\n    secrets:\n      t: x\n", "secrets"),
            "every secret at once": ("env:\n  T: ${{ toJSON(secrets) }}\n", "secrets"),
            "a listed trigger": ("on:\n  - pull_request_target\n", "privileged trigger"),
            "an environment": ("jobs:\n  a:\n    environment: prod\n", "environment"),
            "a write": ("permissions:\n  contents: write\n", "write permission"),
            "an id token": ("permissions:\n  id-token: write\n", "write permission"),
            "write-all": ("permissions: write-all\n", "write permission"),
            "a target trigger": ("on:\n  pull_request_target:\n", "privileged trigger"),
            "a run trigger": ("on:\n  workflow_run:\n", "privileged trigger"),
            "a call": (
                "jobs:\n  a:\n    uses: o/r/.github/workflows/x.yml@v1\n",
                "reusable workflow call",
            ),
            "a gate": ("run: python ansible/checks/run_check_tests.py main\n", "standards gate"),
        }
        for name, (text, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, hold_reasons(text))
        plain = (
            "env:\n  T: ${{ secrets.GITHUB_TOKEN }}\npermissions: {}\njobs:\n  a:\n    runs-on: x\n"
        )
        self.assertEqual([], hold_reasons(plain))

    def test_a_workflow_or_action_is_owned_exactly_when_it_matches_the_hold_rule(self) -> None:
        # Read from each file's own text, so a new workflow that holds a secret, grants a write or
        # runs a gate cannot be released by a name no line matches, and a line cannot take an
        # ordinary workflow to the owner.
        files = workflow_and_action_files()
        self.assertGreaterEqual(len(files), 10)
        for file in files:
            path = file.relative_to(ROOT).as_posix()
            reasons = hold_reasons(file.read_text(encoding="utf-8"))
            with self.subTest(path=path, reasons=reasons):
                self.assertEqual([OWNER] if reasons else [], owners_of(path, self.rules))

    def test_dropping_a_line_or_adding_a_secret_is_caught(self) -> None:
        # The sabotage of the two halves of the rule: a bearing file that loses its line, and a
        # released file that gains a secret, each give an owner answer the hold rule refuses.
        path = ".github/workflows/release.yml"
        without = [rule for rule in self.rules if rule[0] != f"/{path}"]
        self.assertEqual(len(self.rules) - 1, len(without))
        self.assertTrue(hold_reasons((ROOT / path).read_text(encoding="utf-8")))
        self.assertEqual([], owners_of(path, without))
        self.assertIn(path, [s.path for s in mismatches(without)])
        released = ".github/workflows/ghost-pin-lag.yml"
        text = (ROOT / released).read_text(encoding="utf-8")
        self.assertEqual([], hold_reasons(text))
        self.assertIn("secrets", hold_reasons(text + "\nenv:\n  T: ${{ secrets.A_TOKEN }}\n"))
        self.assertEqual([], owners_of(released, self.rules))

    def test_a_script_is_owned_exactly_when_a_secret_bearing_file_names_it(self) -> None:
        # Tests are ordinary: no secret reaches the job that runs them.
        named: set[str] = set()
        for file in workflow_and_action_files():
            text = file.read_text(encoding="utf-8")
            if hold_reasons(text):
                named |= set(re.findall(r"\.github/scripts/([\w-]+\.(?:py|txt|sh))", text))
        named = {f".github/scripts/{n}" for n in named if not n.startswith("test_")}
        self.assertGreaterEqual(len(named), 4)
        scripts = [f for f in repository_files() if f.startswith(".github/scripts/")]
        scripts = [f for f in scripts if "__pycache__" not in f and not f.endswith(".md")]
        self.assert_owned(sorted(named))
        self.assert_unowned([f for f in scripts if f not in named and f not in PINNING_TESTS])

    def test_a_workflow_that_gates_a_deploy_is_owned(self) -> None:
        # Any workflow that waits on an environment is owned, and every required job name still
        # exists, so a renamed job is seen.
        required_jobs = (
            "Type check",
            "Type check (mail)",
            "Lint + test (mail/provision)",
            "Type check (hetzner)",
            "Type check + test (hetzner-host)",
            "Lint + test (hetzner/provision)",
            "Validate (edge Caddy config)",
            "Test (scripts)",
            "Audit (Pulumi secrets + state backends)",
            "Validate (monitoring stack config)",
            "Lint and test the Ansible roles",
        )
        workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertGreaterEqual(len(workflows), 10)
        emitted: set[str] = set()
        for workflow in workflows:
            text = workflow.read_text(encoding="utf-8")
            found = re.findall(r"^    name: (.+?)\s*$", text, re.MULTILINE)
            emitted |= {m.strip("'\"") for m in found}
            if re.search(r"^    +environment:", text, re.MULTILINE):
                with self.subTest(workflow=workflow.name):
                    path = f".github/workflows/{workflow.name}"
                    self.assertEqual([OWNER], owners_of(path, self.rules))
        self.assertEqual(set(required_jobs) - emitted, set(), "a required job no workflow emits")

    def test_the_dependabot_settings_and_other_github_files_have_no_owner(self) -> None:
        # There is no /.github/ blanket (an owner ruling removed it): only the secret-bearing
        # files are listed. Dependabot settings, templates and the like are agent-reviewed.
        self.assert_unowned(
            [
                ".github/dependabot.yml",
                ".github/ISSUE_TEMPLATE/bug.yml",
                ".github/pull_request_template.md",
                ".github/FUNDING.yml",
            ]
        )

    def test_the_agent_instructions_are_owned(self) -> None:
        self.assert_owned(AGENT_PATHS)

    def test_the_scan_and_standards_exemptions_are_owned(self) -> None:
        self.assert_owned(EXEMPTION_PATHS)

    def test_the_trust_roots_are_owned(self) -> None:
        self.assert_owned(TRUST_PATHS)

    def test_a_new_file_in_a_trust_directory_is_owned_before_it_is_listed(self) -> None:
        self.assert_owned(["ansible/trust/newhost.yml"])

    def test_a_value_sealed_to_any_host_is_owned_before_one_is_committed(self) -> None:
        # A sealed value is ciphertext, so no reviewer can read what a host would install.
        sealed = "ansible/roles/host_age_identity/files/sealed"
        self.assert_owned([f"{sealed}/{host}/a-value.age" for host in ("ops1", "a_new_host")])
        # The rest of the role is legible, so it stays with the reviewer App.
        self.assert_unowned(["ansible/roles/host_age_identity/tasks/main.yml"])

    def test_the_checks_gate_programs_are_owned_and_their_tests_are_not(self) -> None:
        # Derived from the checkout: every non-Markdown file under ansible/checks/ is the owner's
        # gate program unless it is a test or a release bookkeeping script, so a new gate is owned.
        self.assert_owned(CHECKS_PATHS)
        files = [
            f
            for f in repository_files()
            if f.startswith("ansible/checks/") and not f.endswith(".md")
        ]
        programs = [
            f
            for f in files
            if not os.path.basename(f).startswith("test_")
            and os.path.basename(f) not in RELEASED_CHECK_FILES
        ]
        tests = [f for f in files if os.path.basename(f).startswith("test_")]
        self.assertGreaterEqual(len(programs), 40)
        self.assert_owned(programs)
        self.assert_owned(["ansible/checks/check_a_new_gate.py"])
        self.assertGreaterEqual(len(tests), 40)
        self.assert_unowned(list(RELEASED_CHECK_TESTS))
        self.assert_owned([f for f in tests if f not in RELEASED_CHECK_TESTS])
        self.assert_unowned([f"ansible/checks/{name}" for name in RELEASED_CHECK_FILES])

    def test_the_lockout_and_access_roles_are_owned(self) -> None:
        # Kind K3: the lock-out and access roles are owned; the backup roles and ordinary host
        # configuration are released, except the keys and the secret reader named here.
        self.assert_owned(LOCKOUT_PATHS)
        self.assert_owned(["ansible/roles/backup_worker/templates/backup-worker-recipients.j2"])
        # The Docker apt trust root (the key, its pins, the repository line, the digest refusal)
        # is a signer root (kind K3); the symlink's target is the key itself.
        self.assert_owned(
            [
                "ansible/roles/host_baseline/files/docker.asc",
                "hetzner/provision/fixtures/docker-apt-key.asc",
                "ansible/roles/host_baseline/vars/main.yml",
                "ansible/roles/host_baseline/defaults/main.yml",
                "ansible/roles/host_baseline/tasks/_docker.yml",
                "ansible/roles/host_baseline/templates/docker.list.j2",
                "ansible/roles/host_baseline/files/51branchleft-unattended-origins",
                # The only call of the ignore-list refusal, and the task that enables fail2ban.
                "ansible/roles/host_baseline/tasks/_updates_fail2ban.yml",
                # The step account's sudoers and key, and the owner's values for ops1 (kind K3).
                "ansible/roles/ci_step_login/tasks/_sudoers.yml",
                "ansible/owner_vars/ops1.yml",
                "ansible/owner_vars/edge1.yml",
                # What turns unattended security updates on.
                "ansible/roles/host_baseline/files/20auto-upgrades",
            ]
        )
        self.assert_unowned(
            [
                "ansible/roles/backup_restore/handlers/main.yml",
                "ansible/roles/backup_worker/defaults/main.yml",
                "ansible/roles/host_baseline/tasks/_journal_retention.yml",
            ]
        )

    def test_the_ordinary_test_legs_of_the_owned_roles_are_released(self) -> None:
        roles = [d.removeprefix("ansible/roles/").rstrip("/") for d in LOCKOUT_DIRECTORIES]
        prefixes = tuple(
            f"ansible/roles/{role}/{leg}/"
            for role in (*roles, "ci_step_login")
            for leg in ("molecule", "tests")
        )
        legs = [f for f in repository_files() if f.startswith(prefixes) and "__pycache__" not in f]
        self.assertGreaterEqual(len(legs), 100)
        self.assert_unowned(
            [f for f in legs if os.path.basename(f) != "CLAUDE.md" and f not in PINNING_TESTS]
        )

    def test_the_backup_secret_files_are_owned(self) -> None:
        self.assert_owned(BACKUP_SECRET_PATHS)

    def test_the_dns_records_are_owned(self) -> None:
        self.assert_owned(DNS_RECORD_PATHS)

    def test_the_tests_that_pin_or_refuse_are_owned(self) -> None:
        self.assert_owned(PINNING_TESTS)

    def test_dns_and_mail_are_owned_whole(self) -> None:
        # Live mail is the owner's: every file under /mail/, the mx1 playbook and variables, and
        # the DNS directory, documents included.
        self.assert_owned(NEVER_LIST_PATHS)

    def test_the_program_that_reads_the_owners_secrets_is_owned(self) -> None:
        # A change to it could send a typed secret elsewhere, or seal it to another key.
        self.assert_owned(["ansible/tools/seal_host_value.py"])
        # The agent's half sees ciphertext only, so it stays with the reviewer App.
        self.assert_unowned(["ansible/tools/sealed_files.py"])

    def test_the_service_register_and_its_checker_are_owned(self) -> None:
        self.assert_owned(REGISTER_PATHS)

    def test_the_human_facing_documents_are_owned_by_the_owner(self) -> None:
        self.assert_owned(DOCUMENT_PATHS)

    def test_the_released_paths_are_not_the_owners(self) -> None:
        self.assert_unowned(RELEASED_PATHS)

    def test_a_new_file_outside_the_owned_paths_is_not_the_owners(self) -> None:
        self.assert_unowned(
            [
                "scripts/a_new_ci_script.py",
                "hetzner/aNewGuard.guard.test.ts",
                "hetzner/aNewProgram.ts",
                "hetzner-host/aNewFirewall.ts",
                "ansible/roles/a_new_role/tasks/main.yml",
                "ansible/roles/a_new_role/library/a_new_module.py",
            ]
        )

    def test_documents_are_the_owners_only_where_they_are_listed(self) -> None:
        # Every tracked markdown file, derived from the checkout so a new document needs no line
        # here. The owned ones are the top README, every CLAUDE.md, and what sits in .claude/.
        # The Markdown under the other owned directories is released (see the release test).
        documents = [
            f
            for f in repository_files()
            if f.endswith(".md")
            and f != "README.md"
            and os.path.basename(f) != "CLAUDE.md"
            and not f.startswith(".claude/")
        ]
        self.assertGreaterEqual(len(documents), 100)
        self.assert_unowned(documents)
        self.assert_owned(["README.md", "CLAUDE.md", ".claude/skills/x/SKILL.md"])

    def test_lockfiles_and_version_pins_are_not_the_owners(self) -> None:
        pin_name = re.compile(r"pnpm-lock\.yaml|\.nvmrc|(pip-)?requirements\.(txt|in|yml)")
        # Under /mail/ they are the owner's with the rest of the directory.
        pins = [
            f
            for f in repository_files()
            if pin_name.fullmatch(os.path.basename(f)) and not f.startswith(OWNED_DIRECTORIES)
        ]
        self.assertGreaterEqual(len(pins), 10)
        self.assert_unowned(pins)

    def test_a_release_is_markdown_under_an_owned_directory(self) -> None:
        # A row with no owner un-owns what it matches. Owning a directory must not add a gate to
        # the Markdown there that merged on the reviewer App before, so each release is
        # `/DIRECTORY/**/*.md` for one of RELEASED_DIRECTORIES.
        released = [
            pattern for pattern, owners in self.rules if not owners and pattern.endswith("**/*.md")
        ]
        expected = [f"/{d}**/*.md" for d in RELEASED_DIRECTORIES]
        self.assertEqual(sorted(expected), sorted(released))

    def test_every_markdown_file_that_was_released_before_the_trim_stays_released(self) -> None:
        # Derived from the checkout: Markdown under /mail/, /hetzner/dns/, /ansible/trust/ and
        # /.github/ has no owner, and every other file under /mail/ has one.
        files = repository_files()
        markdown = [f for f in files if f.endswith(".md") and f.startswith(RELEASED_DIRECTORIES)]
        self.assertGreaterEqual(len(markdown), 20)
        self.assert_unowned(markdown)
        other_mail = [
            f
            for f in files
            if f.startswith("mail/") and not f.endswith(".md") and f not in RELEASED_MAIL_TESTS
        ]
        self.assertGreaterEqual(len(other_mail), 10)
        self.assert_owned(other_mail)
        self.assert_unowned(list(RELEASED_MAIL_TESTS))

    def test_every_row_is_in_a_sorted_block(self) -> None:
        # Rows in one block are in order of their patterns, so two changes that add rows at
        # different places in a block do not edit the same lines. The last block is the standards
        # template, whose order SYNC-1 fixes.
        blocks = [[row.split()[0] for row in block] for block in blocks_of(self._text())]
        self.assertGreaterEqual(len(blocks), 3)
        for block in blocks[:-1]:
            with self.subTest(first=block[0]):
                self.assertEqual(sorted(block), block)
        self.assertEqual([p for p, _ in STANDARDS_TEMPLATE], blocks[-1])

    def test_a_block_does_not_mix_owned_and_released_rows(self) -> None:
        # What makes the order inside a block free: no block holds rows with and without an owner.
        for block in blocks_of(self._text()):
            self.assertEqual(1, len({len(row.split()) > 1 for row in block}))

    def test_a_change_that_drops_an_owner_is_found(self) -> None:
        # The comparison the owner reads with `codeowners_match.py --against OLD`: a file that
        # had an owner and has none is lost, one that had none and has one is gained.
        old = [("/a/", [OWNER])]
        files = ["a/x.py", "a/y.py", "b/z.py"]
        self.assertEqual(([], []), owner_changes(old, old, files))
        self.assertEqual((["a/x.py"], []), owner_changes(old, old + [("/a/x.py", [])], files))
        self.assertEqual(([], ["b/z.py"]), owner_changes(old, old + [("/b/", [OWNER])], files))
        self.assertEqual(
            ([], []), owner_changes(old, [("/a/x.py", [OWNER]), ("/a/", [OWNER])], files)
        )

    def test_every_listed_file_exists(self) -> None:
        # A path typed wrongly in a list here owns nothing and nothing says so.
        listed = (
            GITHUB_PATHS
            + ORDINARY_GITHUB_PATHS
            + AGENT_PATHS
            + EXEMPTION_PATHS
            + TRUST_PATHS
            + NEVER_LIST_PATHS
            + PINNING_TESTS
            + BACKUP_SECRET_PATHS
            + DNS_RECORD_PATHS
            + REGISTER_PATHS
            + DOCUMENT_PATHS
            + RELEASED_PATHS
            + [sample.path for sample in SAMPLES]
        )
        for path in listed:
            if path in STANDS_FOR_MORE or path in PENDING:
                continue
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).exists(), path)

    def test_the_last_matching_line_wins(self) -> None:
        rules = [("/a/", [OWNER]), ("/a/b.py", ["@someone-else"])]
        self.assertEqual(["@someone-else"], owners_of("a/b.py", rules))
        self.assertEqual([OWNER], owners_of("a/c.py", rules))
        self.assertEqual([], owners_of("z/c.py", rules))

    def test_a_line_with_no_owner_un_owns_what_it_matches(self) -> None:
        rules = [("/a/", [OWNER]), ("*.md", [])]
        self.assertEqual([], owners_of("a/README.md", rules))
        self.assertEqual([OWNER], owners_of("a/x.py", rules))

    @staticmethod
    def _text() -> str:
        return CODEOWNERS.read_text(encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
