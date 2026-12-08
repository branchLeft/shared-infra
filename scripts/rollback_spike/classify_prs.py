"""Classify the last N merged shared-infra PRs that touch ansible/, from the history of origin/main.

Each PR (one squash commit on main) gets a set of flags from its file list:
  role_added   a role's tasks/main.yml is added
  logic        a role's tasks/, handlers/, library/ or meta/ changed
  content      a role's templates/, files/, defaults/ or vars/ changed, or a file outside ansible/ that a
               role delivers through a symlink under its files/ (for example hetzner/control-plane/stack)
  role_aux     a role's tests, molecule scenario, README or other file
  owner_vars   ansible/owner_vars/
  playbook     ansible/playbooks/, inventories/, trust/ (host enrolment and composition)
  tooling      ansible/tools/, checks/, harness/, patterns/, other ansible/ files
The class is the first that applies: role_added, logic, content, role_aux_only, owner_vars_only,
playbook_or_tooling_only.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections import Counter

REPO = "/Users/robertmurray/branchLeft/shared-infra"
LIMIT = int(sys.argv[1]) if len(sys.argv) > 1 else 50

# Directories outside ansible/ that a role delivers through a symlink in its files/ (read from origin/main).
DELIVERED = (
    ("mail/provision/", "mx1_stack"),
    ("hetzner/provision/fixtures/docker-apt-key.asc", "host_baseline"),
    ("hetzner/edge-t/stack", "edge_stack"),
    ("hetzner/edge/stack", "edge_stack"),
    ("hetzner/monitoring/", "monitoring_stack"),
    ("hetzner/provision/node-exporter.service", "node_exporter"),
    ("hetzner/control-plane/stack", "control_plane"),
    ("hetzner/nextcloud1/", "nextcloud_stack"),
    ("hetzner/status/stack", "status_page"),
)
ROLE = re.compile(r"^ansible/roles/([^/]+)/(.*)$")
CONTENT_DIRS = ("templates/", "files/", "defaults/", "vars/")
LOGIC_DIRS = ("tasks/", "handlers/", "library/", "meta/")


def git(*args: str) -> str:
    """Run a read-only git command in the repo."""
    return subprocess.run(
        ["git", "-C", REPO, *args], capture_output=True, text=True, check=True
    ).stdout


def commits() -> list[tuple[str, str]]:
    """Return (sha, subject) of the newest commits on origin/main that touch ansible/."""
    out = git(
        "log",
        "origin/main",
        "--first-parent",
        f"-{LIMIT}",
        "--format=%H\t%s",
        "--",
        "ansible/",
    )
    return [(a, b) for a, b in (line.split("\t", 1) for line in out.splitlines())]


def flags(sha: str) -> dict[str, set[str]]:
    """Return the flags for one commit, each with the role or area names it touched."""
    found: dict[str, set[str]] = {
        k: set()
        for k in (
            "role_added",
            "logic",
            "libmeta",
            "content",
            "role_aux",
            "owner_vars",
            "playbook",
            "tooling",
        )
    }
    out = git("show", "--name-status", "--format=", "-M", sha)
    for row in (line.split("\t") for line in out.splitlines() if line.strip()):
        status, path = row[0][0], row[-1]
        match = ROLE.match(path)
        if match:
            role, rest = match.group(1), match.group(2)
            if status == "A" and rest == "tasks/main.yml":
                found["role_added"].add(role)
            elif rest.startswith(("tasks/", "handlers/")):
                found["logic"].add(role)
            elif rest.startswith(("library/", "meta/")):
                found["libmeta"].add(role)
            elif rest.startswith(CONTENT_DIRS):
                found["content"].add(role)
            else:
                found["role_aux"].add(role)
        elif path.startswith("ansible/owner_vars/"):
            found["owner_vars"].add(path.split("/")[-1])
        elif path.startswith(
            ("ansible/playbooks/", "ansible/inventories/", "ansible/trust/")
        ):
            found["playbook"].add(path.split("/")[1])
        elif path.startswith("ansible/"):
            found["tooling"].add(path.split("/")[1])
        else:
            for prefix, role in DELIVERED:
                if path.startswith(prefix):
                    found["content"].add(role + "(via symlink)")
    return found


def classify(f: dict[str, set[str]]) -> str:
    """Return the class: the first rule that applies."""
    if f["role_added"]:
        return "role_added"
    if f["logic"]:
        return "tasks_handlers_meta_changed"
    if f["libmeta"]:
        return "library_or_meta_changed_no_tasks"
    if f["content"]:
        return "content_only"
    if f["role_aux"] and not (f["owner_vars"] or f["playbook"] or f["tooling"]):
        return "role_tests_docs_only"
    if f["owner_vars"] and not (f["playbook"] or f["tooling"]):
        return "owner_vars_only"
    return "playbook_or_tooling_only"


def main() -> int:
    """Print one row per PR and the counts."""
    counts: Counter[str] = Counter()
    for sha, subject in commits():
        f = flags(sha)
        klass = classify(f)
        counts[klass] += 1
        detail = ";".join(f"{k}={','.join(sorted(v))}" for k, v in f.items() if v)
        print(f"{sha[:8]}\t{klass}\t{detail}\t{subject[:80]}")
    print()
    for klass, n in counts.most_common():
        print(f"{n}\t{klass}")
    print(f"{sum(counts.values())}\ttotal")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
