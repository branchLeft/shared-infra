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
GITHUB_PATHS = [
    ".github/CODEOWNERS",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    ".github/workflows/standards.yml",
    ".github/workflows/docs-lint.yml",
    ".github/workflows/ghost-pin-lag.yml",
    ".github/workflows/a_new_workflow.yml",
    ".github/actions/ci-skip/action.yml",
    ".github/actions/a_new_action/action.yml",
    ".github/scripts/secret_alert_pager.py",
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
    "hetzner/dns/zone.json",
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

# The lock-out roles and the data roles, owned whole (kind (h) of CODEOWNERS): a role that can
# lock the owner out of a host or lose data. Their Markdown is released, as the rule requires.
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
    "ansible/roles/backup_restore/tasks/main.yml",
    "ansible/roles/backup_worker/defaults/main.yml",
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
    "ansible/owner_vars/edge1.yml",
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

# The lock-out and data role directories, each owned whole (kind (h)).
LOCKOUT_DIRECTORIES = tuple(
    f"ansible/roles/{role}/"
    for role in (
        "backup_restore",
        "backup_worker",
        "breakglass_mint_host",
        "ci_jump",
        "control_plane_db",
        "db1_grants",
        "deploy_tooling",
        "edge_firewall",
        "egress_nat",
        "host_baseline",
        "pull_trigger",
        "tunnel_account",
    )
)

# The files in ansible/checks that decide a release, a host, a never-return, go-live, an approval,
# or whether a gate lets a check pass, or are the proof or tests of one (kind (i) in CODEOWNERS).
# Each must be owned. Removing one owner line turns the test red for that file.
DECIDER_PATHS = [
    "ansible/checks/check_secret_no_log.py",
    "ansible/checks/secret_no_log_baseline.yml",
    "ansible/checks/check_tunnel_account_ancestors.py",
    "ansible/checks/run_check_tests.py",
    "ansible/checks/run_role_unit_tests.py",
    "ansible/checks/shard_results.py",
    "ansible/checks/shard_results_fixture.json",
    "ansible/checks/test_check_secret_no_log.py",
    "ansible/checks/test_check_tunnel_account_ancestors.py",
    "ansible/checks/test_run_check_tests.py",
    "ansible/checks/test_run_role_unit_tests.py",
    "ansible/checks/test_shard_results.py",
    "ansible/checks/release_steps.py",
    "ansible/checks/release_cut.py",
    "ansible/checks/release_gate.py",
    "ansible/checks/release_select.py",
    "ansible/checks/release_record.py",
    "ansible/checks/delivery_select.py",
    "ansible/checks/check_delivery.py",
    "ansible/checks/check_enrolment.py",
    "ansible/checks/check_pins.py",
    "ansible/checks/ci_select.py",
    "ansible/checks/go_live.py",
    "ansible/checks/risk_class.py",
    "ansible/checks/risk_class.json",
    "ansible/checks/return_never.py",
    "ansible/checks/return_never.json",
    "ansible/checks/return_never_record.py",
    "ansible/checks/return_never_sample.json",
    "ansible/checks/sabotage_risk_class.py",
    "ansible/checks/delivered_hosts.json",
    "ansible/checks/accepted_gaps.py",
    "ansible/checks/accepted_gaps.json",
    "ansible/checks/blocking_shards.py",
    "ansible/checks/blocking_shards.json",
    "ansible/checks/codeowners_match.py",
    "ansible/checks/merge_group_proof.py",
    "ansible/checks/third_party_images.yml",
    "ansible/checks/pip-requirements.txt",
    "ansible/checks/host_roles/edge1.yml",
    "ansible/checks/test_codeowners.py",
    "ansible/checks/test_release_steps.py",
    "ansible/checks/test_check_delivery.py",
    "ansible/checks/test_check_pins.py",
    "ansible/checks/test_risk_class.py",
    "ansible/checks/test_return_never.py",
    "ansible/checks/test_merge_group_proof.py",
]

# Files in ansible/checks that decide nothing: lints, per-host lists and tests of them. Released
# with the rest of the directory (the Markdown too).
KEPT_CHECKS_PATHS = [
    "ansible/checks/check_required_inputs.py",
    "ansible/checks/offline_render.py",
    "ansible/checks/sabotage_offline_render.py",
    "ansible/checks/hand_installers.yml",
    "ansible/checks/deploy_tooling_vars.py",
    "ansible/checks/daily_red_issue.py",
    "ansible/checks/test_edge_single_home.py",
    "ansible/checks/test_plan_output_size.py",
]

# A file a decider names by its file name (or imports by module name) is a decider's input. The
# closure test follows those names from every owned file here and from the two workflows that run
# a decider, and every file it reaches that is not Markdown must be owned.
REFERENCED_NAME = re.compile(r"(?<![\w.-])([A-Za-z_][\w-]*\.(?:py|json|yml|txt))(?![\w-])")
IMPORTED_MODULE = re.compile(r"^(?:from|import)[ \t]+([A-Za-z_]\w*)", re.M)
CHECKS_RUN_BY_WORKFLOW = re.compile(r"ansible/checks/([\w./-]+)")
DECIDER_WORKFLOWS = ("release.yml", "ansible-environment-probe.yml")


def code_of(text: str) -> str:
    """The text without its comment lines and trailing comments: a name in a comment is a note,
    not a read or an import, so it does not bring its file into a decider's inputs."""
    kept = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        kept.append(re.sub(r"\s#.*$", "", line))
    return "\n".join(kept)


# The directories whose Markdown CODEOWNERS releases again after owning the directory whole.
RELEASED_DIRECTORIES = (
    ".github/",
    "ansible/checks/",
    *LOCKOUT_DIRECTORIES,
    "ansible/trust/",
    "hetzner/dns/",
    "mail/",
)

# The directories CODEOWNERS owns whole.
OWNED_DIRECTORIES = (
    ".claude/",
    ".github/",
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


def hold_reasons(text: str, is_action: bool) -> list[str]:
    """Why a workflow or action file stays owned, read from its own text.

    See test_codeowners.comments.md, block 2.
    """
    out: list[str] = []
    if (
        re.search(r"(?<![\w-])secrets\.(?!GITHUB_TOKEN\b)[A-Za-z_]", text)
        or re.search(r"(?<![\w-])secrets\[", text)
        or re.search(r"secrets:\s*inherit", text)
    ):
        out.append("secrets")
    if re.search(r"^\s+environment:", text, re.M):
        out.append("environment")
    if re.search(r"^\s+[a-z-]+:\s*write\s*(#.*)?$", text, re.M) or re.search(
        r"permissions:\s*write-all", text
    ):
        out.append("write permission")
    if re.search(r"workflow_call:", text) and re.search(r"^\s{4}secrets:\s*$", text, re.M):
        out.append("workflow_call secrets")
    if not is_action and not re.search(r"^permissions:", text, re.M):
        start = re.search(r"^jobs:\s*$", text, re.M)
        body = text[start.end() :] if start else ""
        pattern = r"^  (?=[A-Za-z0-9_.-]+:\s*(?:#.*)?$)"
        jobs = re.split(pattern, body, flags=re.M)[1:]
        if not jobs or any(not re.search(r"^    permissions:", job, re.M) for job in jobs):
            out.append("no permissions block")
    return out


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

    def test_github_workflows_actions_scripts_and_settings_are_owned(self) -> None:
        self.assert_owned(GITHUB_PATHS)

    def test_the_hold_rule_reads_what_it_names(self) -> None:
        cases = {
            "a secret": ("env:\n  T: ${{ secrets.TOKEN }}\n", "secrets"),
            "an environment": ("jobs:\n  a:\n    environment: prod\n", "environment"),
            "a write": ("permissions:\n  contents: write\n", "write permission"),
            "no block": ("on: push\njobs:\n  a:\n    runs-on: x\n", "no permissions block"),
        }
        for name, (text, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, hold_reasons(text, False))
        plain = "env:\n  T: ${{ secrets.GITHUB_TOKEN }}\npermissions: {}\n"
        self.assertEqual([], hold_reasons(plain, False))

    def test_a_workflow_or_action_that_matches_the_hold_rule_is_owned(self) -> None:
        # The rule is read from each file's own text, so a new workflow that holds a secret or
        # grants a write cannot be released by a name no line matches. The scripts a workflow
        # runs from .github/scripts/ stay owned with it.
        files = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
        files += sorted((ROOT / ".github" / "actions").glob("*/action.y*ml"))
        self.assertGreaterEqual(len(files), 10)
        for file in files:
            path = file.relative_to(ROOT).as_posix()
            reasons = hold_reasons(file.read_text(encoding="utf-8"), "/actions/" in path)
            if reasons:
                with self.subTest(path=path, reasons=reasons):
                    self.assertEqual([OWNER], owners_of(path, self.rules))
        pager_dir = ROOT / ".github" / "scripts"
        scripts = sorted(p.relative_to(ROOT).as_posix() for p in pager_dir.iterdir())
        self.assertTrue(scripts)
        self.assert_owned(scripts)

    def test_a_workflow_that_gates_a_deploy_or_emits_a_required_check_is_owned(self) -> None:
        # A workflow nothing names is released, so one that adds an approval environment, or a
        # job a required check is named after, would slip out of the owner's review. This reads
        # every workflow: any that waits on an environment, or emits a required job, must be owned.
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
            names = {m.strip("'\"") for m in found}
            emitted |= names
            gates = bool(re.search(r"^    +environment:", text, re.MULTILINE)) or bool(
                names & set(required_jobs)
            )
            if gates:
                with self.subTest(workflow=workflow.name):
                    path = f".github/workflows/{workflow.name}"
                    self.assertEqual([OWNER], owners_of(path, self.rules))
        self.assertEqual(set(required_jobs) - emitted, set(), "a required job no workflow emits")

    def test_every_workflow_action_and_script_is_owned(self) -> None:
        # Derived from the checkout, so a new workflow, action or script needs no line here.
        # The Markdown beside them is released, and has its own test.
        directories = (".github/workflows/", ".github/actions/", ".github/scripts/")
        files = [
            f for f in repository_files() if f.startswith(directories) and not f.endswith(".md")
        ]
        self.assertGreaterEqual(len(files), 10)
        self.assert_owned(files)

    def test_the_dependabot_settings_and_other_github_files_have_no_owner(self) -> None:
        # There is no /.github/ blanket (an owner ruling removed it): only the
        # workflows, actions and scripts are listed. Dependabot settings, templates and the
        # like are agent-reviewed.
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

    def test_the_deciders_in_ansible_checks_are_owned(self) -> None:
        # Removing one decider's line turns this red for that file.
        self.assert_owned(DECIDER_PATHS)
        self.assert_owned(["ansible/checks/host_roles/a_new_host.yml"])

    def test_the_rest_of_ansible_checks_is_released(self) -> None:
        # Lints, per-host lists and their tests, which decide nothing, have no owner.
        self.assert_unowned(KEPT_CHECKS_PATHS)
        self.assert_unowned(["ansible/checks/check_a_new_lint.py"])

    def test_every_file_a_decider_imports_or_reads_is_owned(self) -> None:
        # Closure: start from every owned, non-test program or list in ansible/checks/ and from the
        # files the two decider workflows run; follow each file name a file names (or module it
        # imports) inside ansible/checks/. Every file reached that is not Markdown must be owned, so
        # a new input of a decider cannot be unowned by accident.
        checks = ROOT / "ansible" / "checks"
        names = {p.name for p in checks.iterdir() if p.is_file()}
        seeds = {
            n
            for n in names
            if not n.endswith(".md")
            and not n.startswith("test_")
            and owners_of(f"ansible/checks/{n}", self.rules) == [OWNER]
        }
        for workflow in DECIDER_WORKFLOWS:
            text = code_of((ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8"))
            seeds |= {m for m in CHECKS_RUN_BY_WORKFLOW.findall(text) if m in names}
        # The walk starts from every owned program or list here; none listed may be missed.
        listed = {
            p.rsplit("/", 1)[-1]
            for p in DECIDER_PATHS
            if p.count("/") == 2 and not p.rsplit("/", 1)[-1].startswith("test_")
        }
        self.assertTrue(listed <= seeds, sorted(listed - seeds))
        reached = set(seeds)
        queue = sorted(seeds)
        while queue:
            name = queue.pop()
            if name.startswith("test_"):
                # A test is proof of a decider, never its input: a name in a test is not followed.
                continue
            text = code_of((checks / name).read_text(encoding="utf-8"))
            named = {m for m in REFERENCED_NAME.findall(text) if m in names}
            modules = {f"{m}.py" for m in IMPORTED_MODULE.findall(text)}
            for ref in (named | (modules & names)) - reached:
                reached.add(ref)
                queue.append(ref)
        for name in sorted(reached):
            if name.endswith(".md"):
                continue
            with self.subTest(file=name):
                self.assertEqual([OWNER], owners_of(f"ansible/checks/{name}", self.rules))

    def test_the_lockout_and_data_roles_are_owned(self) -> None:
        # Kind (h): the eight lock-out roles and the four data roles, each owned whole.
        self.assert_owned(LOCKOUT_PATHS)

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
        # Under /mail/ they are the owner's with the rest of the directory. The one pin that
        # decides (the pip that check_pins reads) is a decider, so it is owned.
        pins = [
            f
            for f in repository_files()
            if pin_name.fullmatch(os.path.basename(f))
            and not f.startswith(OWNED_DIRECTORIES)
            and f not in DECIDER_PATHS
        ]
        self.assertGreaterEqual(len(pins), 10)
        self.assert_unowned(pins)

    def test_a_release_is_markdown_under_an_owned_directory(self) -> None:
        # A row with no owner un-owns what it matches. Owning a directory must not add a gate to
        # the Markdown there that merged on the reviewer App before, so each release is
        # `/DIRECTORY/**/*.md` for one of RELEASED_DIRECTORIES.
        released = [pattern for pattern, owners in self.rules if not owners]
        expected = [f"/{d}**/*.md" for d in RELEASED_DIRECTORIES]
        self.assertEqual(sorted(expected), sorted(released))

    def test_every_markdown_file_that_was_released_before_the_trim_stays_released(self) -> None:
        # Derived from the checkout: Markdown under /mail/, /hetzner/dns/, /ansible/trust/ and
        # /.github/ has no owner, and every other file under /mail/ has one.
        files = repository_files()
        markdown = [f for f in files if f.endswith(".md") and f.startswith(RELEASED_DIRECTORIES)]
        self.assertGreaterEqual(len(markdown), 20)
        self.assert_unowned(markdown)
        other_mail = [f for f in files if f.startswith("mail/") and not f.endswith(".md")]
        self.assertGreaterEqual(len(other_mail), 10)
        self.assert_owned(other_mail)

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
            + AGENT_PATHS
            + EXEMPTION_PATHS
            + TRUST_PATHS
            + NEVER_LIST_PATHS
            + REGISTER_PATHS
            + DOCUMENT_PATHS
            + RELEASED_PATHS
            + DECIDER_PATHS
            + KEPT_CHECKS_PATHS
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
