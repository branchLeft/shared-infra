"""The size of demo1's plan must not grow with the host, and its shown diff stays under the cap.

The plan job of the gated apply reads one host's check-mode output and withholds all of it when it
is over 300,000 bytes (900,000 in all) or matches the secret scan. demo1's plan was once
1,029,385 bytes, far more than the files its roles ship, so two things are held here:

- a task of demo1's roles loops over nothing the host decides. A loop prints one line per item in
  every run, and a list made by a command on the host (the links under the scanned roots) has as
  many items as the host has links. A loop over a fixed list or a registered result of one is
  bounded by the role, and is not a finding. The one loop over a host list that remains is named in
  BOUNDED_HOST_LOOPS with the reason it is small.
- the refusal of the host scan (roles/demo1_build/tasks/_holder_scan.yml) names a bounded part of
  the unlisted paths. A host once held thousands, and a message naming every one was 486,151 bytes,
  printed twice, in front of the credential scan.
- the files the roles copy, with their diffs shown, add up to less than SHOWN_DIFF_BUDGET bytes in
  the worst single plan. Ansible skips the diff of a source over 104,448 bytes, and a task that sets
  `diff: false` shows none, so only the rest is counted, once per loop item. A copy that runs only
  on a host that already holds its files (PRESENCE_GUARDS) is skipped in the plan of a fresh host,
  so its bytes and a fresh host's other bytes never meet in one plan (see worst_plan_bytes).
- the vendored, built files of a guarded role (export_bundler's bundler, 130,866 bytes) show no
  diff at all: each is copied with `diff: false` and shown by its size and sha256, one line per
  file (DIGEST_LINE_BYTES). Shown whole, a rewrite of them took two stress plans over the cap.

See README.md, "test_plan_output_size.py".
"""

from __future__ import annotations

import re
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path

from check_pins import load_yaml
from test_plan_diff_scan import (
    COPIERS,
    CREDENTIAL_ASSIGNMENT,
    ROOT,
    Env,
    _including_environments,
    _loop_environments,
    _module_args,
    _source_files,
    render,
    role_variables,
    tasks_of,
)

PLAYBOOKS = ROOT / "ansible" / "playbooks"
DEMO1 = PLAYBOOKS / "demo1.yml"
APP1 = PLAYBOOKS / "app1.yml"
# Ansible shows no diff for a source over this size (MAX_FILE_SIZE_FOR_DIFF).
ANSIBLE_DIFF_LIMIT = 104448
# The shown diff of the files demo1's and app1's roles copy, in bytes, for the worst single plan.
# The plan's cap per host is 300,000, and this is not an estimate of a plan: Ansible shows a diff
# only for a file that changes, and the plans measured on 27 Nov for hosts that were not changing
# were 35,000 to 134,000 bytes in all. Two plans are held to the budget, and worst_plan_bytes
# takes the larger:
# - a fresh host's first plan shows every copied file as new, except the files a presence-guarded
#   copy would write (PRESENCE_GUARDS): those copies are skipped there, because the directory they
#   write into does not exist in check mode (export_bundler README "Check mode", proven by its
#   `plan` scenario). Counted as if every other file were new.
# - a bump of the guarded files on a host that already holds them, with OTHER_ROLES_IN_A_BUMP of
#   the host's other roles changed in the same plan: the guarded files shown as new (an upper bound
#   for a diff that shows hunks) and the largest other role's copies.
# Two stress plans are held to the budget as well, though no delivery has produced them:
# - a bump with STRESS_OTHER_ROLES of the host's other roles changed in the same plan;
# - a rewrite of the guarded files, each shown at REWRITE_FACTOR times its size, since the old and
#   the new text are both in the diff, with the largest other role's copies.
# The guarded files are the vendored, built files of the bundler and nobody reads them in a plan,
# so they show no diff: only their lines of size and sha256 (DIGEST_LINE_BYTES) are counted. When
# they were diffed whole, the bump of the bundler to 664ef25f took them from 69,099 to 130,866
# bytes, and a rewrite of them with one other role was 401,217 bytes on app1 and 389,868 on demo1,
# and a bump with two other roles 310,011 on app1: all over the cap, so withheld from the approver.
# Not modelled: a rewrite together with two other roles, and a rewrite of any non-guarded role's
# files, which the plans count once.
SHOWN_DIFF_BUDGET = 300_000
# The plan job's cap per host, in bytes: the gated apply withholds a host's plan over it. Its one
# home is the gated-apply workflow, which is not in this checkout and cannot be read here, so the
# value is mirrored and SHOWN_DIFF_BUDGET is held to it. A change to the cap there is a change here.
PLAN_JOB_CAP_BYTES = 300_000
# A delivery may change this many of the host's other roles in the same plan, beside the guarded
# files. The bump plan counts the largest. The stress bump counts STRESS_OTHER_ROLES.
OTHER_ROLES_IN_A_BUMP = 1
STRESS_OTHER_ROLES = 2
# A near-total rewrite of a guarded file shows the old text and the new text, and the host holds
# the old copy, so the shown diff is about twice the file. Counted for the guarded files with one
# other role beside them: the stress rewrite.
REWRITE_FACTOR = 2
# One line of the plan's report of a vendored file by its size and sha256 (tasks/_bundler.yml), in
# bytes, as the plan prints it: the host and the label, then the message with the path, the size and
# the 64-digit digest. Counted by hand at about 230 for the longest path; held at this.
DIGEST_LINE_BYTES = 300
# A loop over a list a command or a find makes on the host. Each is a task file and a task name, and
# why the list has a few items at most. None is added for a scan: a list that grows with the host
# is collected in one expression and not looped.
BOUNDED_HOST_LOOPS: dict[tuple[str, str], str] = {
    (
        "ansible/roles/demo1_build/tasks/_candidate.yml",
        "Remove the superseded per-slot candidates",
    ): "one file per slot of the slot table, left by an earlier version of the role",
    (
        "ansible/roles/export_bundler/tasks/_bundler.yml",
        "Remove what the pinned release does not hold from dist",
    ): "files an earlier release left in the bundler's dist directory, none once converged",
}
# A role whose copies are skipped in the plan of a fresh host, with the `when` that does it: the
# role's copy tasks must carry exactly this condition, or the role is counted as if it were not
# guarded. The condition is the existence of the directory the copies write into, which check mode
# does not make.
PRESENCE_GUARDS: dict[str, str] = {"export_bundler": "export_bundler_dist_stat.stat.exists"}
# The vendored files are the ones a guard covers; the role's other copies (its own scripts and
# templates) are written on a fresh host too and are counted as new.
VENDORED_TREE = "/files/ghost-platform/"
HOST_LISTS = re.compile(r"\.(stdout_lines|stdout|files|content)\b")
LOOP_KEYS = ("loop", "with_items", "with_list", "with_dict", "with_fileglob", "with_lines")


SECRET_HOLDERS = ROOT / "ansible" / "roles" / "demo1_build" / "tasks" / "_holder_scan.yml"
DEMO1_VARS = ROOT / "ansible" / "roles" / "demo1_build" / "vars" / "main.yml"
# The most paths and directories a refusal may name, and what one full message may weigh.
MOST_PATHS_NAMED = 50
MOST_DIRECTORIES_NAMED = 20
# A name of a list in a message that is bounded by what the role does to it before the message.
SHOWN_LISTS = ("demo1_build_secret_unlisted_shown", "demo1_build_secret_unlisted_by_directory")
JOIN_OF = re.compile(r"(\w+)\s*\|\s*join\b")


def refusal_messages() -> Iterator[tuple[str, str]]:
    """Yield (task name, message) of each fail and debug task of the host scan."""
    document, _problem = load_yaml(SECRET_HOLDERS)
    for task in document if isinstance(document, list) else []:
        for module in ("ansible.builtin.fail", "ansible.builtin.debug"):
            args = task.get(module)
            if isinstance(args, dict) and isinstance(args.get("msg"), str):
                yield str(task.get("name", "")), args["msg"]


def demo1_role_names() -> list[str]:
    """Return the roles the demo1 playbook lists."""
    return playbook_role_names(DEMO1)


def playbook_role_names(playbook: Path) -> list[str]:
    """Return the names of the roles a playbook lists, in order."""
    names: list[str] = []
    document, _problem = load_yaml(playbook)
    for play in document if isinstance(document, list) else []:
        for entry in play.get("roles", []) if isinstance(play, dict) else []:
            value = entry.get("role", entry.get("name")) if isinstance(entry, dict) else entry
            names.append(Path(str(value)).name)
    return names


def host_loops(root: Path, names: list[str]) -> Iterator[tuple[str, str, str]]:
    """Yield (file, task name, loop text) for each loop over a list the host makes."""
    for name in names:
        for path, task, _off in tasks_of(root / "ansible" / "roles" / name):
            for key in LOOP_KEYS:
                spec = task.get(key)
                if isinstance(spec, str) and HOST_LISTS.search(spec):
                    yield path.relative_to(root).as_posix(), str(task.get("name", "")), spec


def _guarded_by(task: dict[str, object], condition: str | None) -> bool:
    """Return whether the task's `when` holds the presence condition."""
    when = task.get("when")
    held = [when] if isinstance(when, str) else when if isinstance(when, list) else []
    return condition is not None and condition in held


def copy_sources(
    root: Path, names: list[str], guards: dict[str, str]
) -> list[tuple[int, str, bool, bool]]:
    """Return (size, role:source, guarded, diff_is_off) of each file a role copies from its tree."""
    roles_dir = root / "ansible" / "roles"
    every = {role.name: role_variables(role) for role in sorted(roles_dir.glob("*"))}
    fallback = {k: v for variables in every.values() for k, v in variables.items()}
    sized: list[tuple[int, str, bool, bool]] = []
    for name in names:
        role = roles_dir / name
        base = {**fallback, **every[name], "role_path": str(role)}
        for path, task, diff_is_off in tasks_of(role):
            used = _module_args(task, COPIERS)
            args = used[1] if used else None
            if used is None or not isinstance(args, dict):
                continue
            src = args.get("src")
            if "content" in args or args.get("remote_src") or not isinstance(src, str):
                continue
            guarded = _guarded_by(task, guards.get(name))
            for outer in _including_environments(role, path, base):
                for env in _loop_environments(task, outer):
                    text = render(src, env)
                    if "{{" in text:
                        continue
                    for source in _source_files(role, used[0], text):
                        where = f"{name}:{source.relative_to(root).as_posix()}"
                        sized.append((source.stat().st_size, where, guarded, diff_is_off))
    return sized


def shown_diff_sources(
    root: Path, names: list[str], guards: dict[str, str]
) -> list[tuple[int, str, bool]]:
    """Return (size, role:source, guarded) of each copied file whose diff the plan would show."""
    return [
        (size, where, guarded)
        for size, where, guarded, diff_is_off in copy_sources(root, names, guards)
        if not diff_is_off and size <= ANSIBLE_DIFF_LIMIT
    ]


def digest_lines(root: Path, names: list[str], guards: dict[str, str]) -> int:
    """Return how many vendored files of the guarded roles the plan shows by size and sha256."""
    return sum(
        1
        for _size, where, _guarded, diff_is_off in copy_sources(root, names, guards)
        if diff_is_off and VENDORED_TREE in where and where.split(":", 1)[0] in guards
    )


def shown_diff_bytes(root: Path, names: list[str]) -> tuple[int, list[tuple[int, str]]]:
    """Return (total, per-source sizes) of the copied files whose diff the plan would show.

    Every file is counted as new and the presence guards are ignored: the most a plan could show if
    nothing were skipped.
    """
    sized = [(size, where) for size, where, _guarded in shown_diff_sources(root, names, {})]
    return sum(size for size, _ in sized), sorted(sized, reverse=True)


def plan_models(
    root: Path, names: list[str], guards: dict[str, str]
) -> tuple[list[tuple[int, str]], list[tuple[int, str]], list[tuple[int, str]]]:
    """Return (held plans, stress plans, per-source sizes), each plan as (bytes, which plan).

    Both kinds are held to the budget (the stress plans are the ones no delivery has produced):
    - a fresh host's first plan: every copy shown as new, the guarded ones skipped;
    - a bump of the guarded files, with OTHER_ROLES_IN_A_BUMP other roles changed as well;
    - a bump with STRESS_OTHER_ROLES other roles changed (stress);
    - a rewrite of the guarded files (REWRITE_FACTOR times their size) with one other role (stress).
    Each plan carries the report lines of the vendored files shown by digest (DIGEST_LINE_BYTES).
    """
    sources = shown_diff_sources(root, names, guards)
    report = DIGEST_LINE_BYTES * digest_lines(root, names, guards)
    fresh = [(size, where) for size, where, guarded in sources if not guarded]
    guarded = [(size, where) for size, where, is_guarded in sources if is_guarded]
    per_role: dict[str, int] = {}
    for size, where in fresh:
        per_role[where.split(":", 1)[0]] = per_role.get(where.split(":", 1)[0], 0) + size
    largest_roles = sorted(per_role.values(), reverse=True)
    guarded_bytes = sum(size for size, _ in guarded)
    held = [
        (sum(size for size, _ in fresh) + report, "a fresh host's first plan"),
        (
            guarded_bytes + report + sum(largest_roles[:OTHER_ROLES_IN_A_BUMP]),
            f"a bump of the guarded files with {OTHER_ROLES_IN_A_BUMP} other role",
        ),
    ]
    stress = [
        (
            guarded_bytes + report + sum(largest_roles[:STRESS_OTHER_ROLES]),
            f"a bump of the guarded files with {STRESS_OTHER_ROLES} other roles",
        ),
        (
            REWRITE_FACTOR * guarded_bytes + report + sum(largest_roles[:1]),
            "a rewrite of the guarded files with one other role",
        ),
    ]
    return held, stress, sorted(fresh + guarded, reverse=True)


def worst_plan_bytes(
    root: Path, names: list[str], guards: dict[str, str]
) -> tuple[int, str, list[tuple[int, str]]]:
    """Return (bytes, which plan, per-source sizes) of the largest held plan's shown diff."""
    held, _stress, ranked = plan_models(root, names, guards)
    total, which = max(held, key=lambda plan: plan[0])
    return total, which, ranked


def stress_over_budget(
    root: Path, names: list[str], guards: dict[str, str], budget: int = SHOWN_DIFF_BUDGET
) -> frozenset[str]:
    """Return the stress plans whose shown diff is over the budget."""
    _held, stress, _ranked = plan_models(root, names, guards)
    return frozenset(which for total, which in stress if total > budget)


def vendored_diffed_in_full(root: Path, names: list[str], guards: dict[str, str]) -> list[str]:
    """Return each file of a guarded role's vendored tree that a copy shows the diff of."""
    return sorted(
        {
            where
            for _size, where, _guarded, diff_is_off in copy_sources(root, names, guards)
            if not diff_is_off and VENDORED_TREE in where and where.split(":", 1)[0] in guards
        }
    )


def digest_report_problems(root: Path, role: str) -> list[str]:
    """Return what is wrong with the role's report of its vendored files by size and sha256.

    The role must have a debug task whose message holds a file's size and sha256, the line it makes
    for each vendored file must not match the plan's secret scan (a file is named operatorToken.js,
    and a `:` or `=` after it reads as an assignment), and one printed line must weigh no more than
    DIGEST_LINE_BYTES.
    """
    role_dir = root / "ansible" / "roles" / role
    messages = [
        args.get("msg")
        for _path, task, _off in tasks_of(role_dir)
        for used in [_module_args(task, frozenset(("debug",)))]
        for args in [used[1] if used else None]
        if isinstance(args, dict)
    ]
    reports = [m for m in messages if isinstance(m, str) and ".stat.size" in m and ".sha256" in m]
    if not reports:
        return [f"{role}: no debug task shows a vendored file by its size and sha256"]
    problems: list[str] = []
    for report in reports:
        tree = role_dir / "files" / "ghost-platform"
        for file in sorted(f for f in tree.rglob("*") if f.is_file()):
            name = file.relative_to(tree).as_posix()
            env: Env = {
                "item": {
                    "item": {"path": name, "sha256": "f" * 64},
                    "stat": {"size": str(file.stat().st_size)},
                }
            }
            line = render(report, env)
            printed = f'ok: [demo1] => (item={name}) => {{\n    "msg": "{line}"\n}}'
            if "{{" in line:
                problems.append(f"{role}: the report line of {name} is not made: {line}")
            elif CREDENTIAL_ASSIGNMENT.search(printed):
                problems.append(f"{role}: the report line of {name} matches the secret scan")
            elif len(printed) > DIGEST_LINE_BYTES:
                problems.append(f"{role}: the report line of {name} is {len(printed)} bytes")
    return problems


def _synthetic_roles(root: Path, specs: tuple[tuple[str, int, str | None], ...]) -> Path:
    """Write roles that copy a directory of the given size, each with an optional `when` guard."""
    for role, size, guard in specs:
        files = root / "ansible" / "roles" / role / "files"
        files.mkdir(parents=True)
        for index in range(size // 20_000):
            (files / f"{index}.txt").write_bytes(b"x" * 20_000)
        tasks = root / "ansible" / "roles" / role / "tasks"
        tasks.mkdir()
        when = f"  when: {guard}\n" if guard else ""
        (tasks / "main.yml").write_text(
            "---\n- name: Copy\n  ansible.builtin.copy:\n    src: files/\n    dest: /x\n" + when
        )
    return root


def _vendored_role(root: Path, diff: str, report: str | None = None, name: str = "a.js") -> Path:
    """Write a role `kept` that copies a vendored file, with the given `diff:` line and report."""
    tree = root / "ansible" / "roles" / "kept" / "files" / "ghost-platform"
    tree.mkdir(parents=True)
    (tree / name).write_text("x" * 12345)
    tasks = root / "ansible" / "roles" / "kept" / "tasks"
    tasks.mkdir()
    text = (
        "---\n- name: Copy\n  ansible.builtin.copy:\n    src: files/ghost-platform/\n"
        "    dest: /x\n" + diff
    )
    if report is not None:
        text += f"- name: Report\n  ansible.builtin.debug:\n    msg: {report}\n"
    (tasks / "main.yml").write_text(text)
    return root


class PlanOutputSizeCase(unittest.TestCase):
    """demo1's plan output is bounded by its roles, not by what the host holds."""

    def test_the_walk_reaches_the_roles_and_the_loop_it_is_about(self) -> None:
        names = demo1_role_names()
        for role in ("demo1_build", "demo1_egress_spool", "pull_trigger"):
            self.assertIn(role, names)
        remaining = {(file, task) for file, task, _ in host_loops(ROOT, names)}
        self.assertEqual(set(BOUNDED_HOST_LOOPS), remaining)

    def test_no_task_loops_over_a_list_the_host_makes(self) -> None:
        found = [
            f"{file}: {task}"
            for file, task, _ in host_loops(ROOT, demo1_role_names())
            if (file, task) not in BOUNDED_HOST_LOOPS
        ]
        self.assertEqual([], found, "\n".join(found))

    def test_a_loop_over_a_command_result_is_found(self) -> None:
        self.assertTrue(HOST_LISTS.search("{{ found.stdout_lines | zip(other.stdout_lines) }}"))
        self.assertFalse(HOST_LISTS.search("{{ demo1_build_slots }}"))
        self.assertFalse(HOST_LISTS.search("{{ demo1_build_units_load.results }}"))

    def test_the_refusal_of_the_host_scan_names_a_bounded_part_of_the_paths(self) -> None:
        messages = dict(refusal_messages())
        refusal = "Refuse a host that holds a secret-bearing file the holder list does not name"
        self.assertIn(refusal, messages)
        for name, message in messages.items():
            for listed in JOIN_OF.findall(message):
                self.assertIn(
                    listed, SHOWN_LISTS, f"{name}: joins {listed}, which grows with the host"
                )
        self.assertNotIn(
            "demo1_build_secret_unlisted |",
            messages[refusal].replace("demo1_build_secret_unlisted | length", ""),
        )
        document, _problem = load_yaml(DEMO1_VARS)
        if not isinstance(document, dict):
            self.fail("vars/main.yml is not a mapping")
        shown = document.get("demo1_build_secret_refusal_paths_shown")
        directories = document.get("demo1_build_secret_refusal_directories_shown")
        self.assertTrue(isinstance(shown, int) and 1 <= shown <= MOST_PATHS_NAMED)
        self.assertTrue(isinstance(directories, int) and 1 <= directories <= MOST_DIRECTORIES_NAMED)

    def test_a_message_joining_every_unlisted_path_is_found(self) -> None:
        self.assertEqual(
            ["demo1_build_secret_unlisted"],
            JOIN_OF.findall("{{ demo1_build_secret_unlisted | join(', ') }}"),
        )
        self.assertEqual(["x_shown"], JOIN_OF.findall("{{ x_shown | join(', ') }}"))

    def test_the_shown_diff_of_the_copied_files_is_inside_the_budget(self) -> None:
        total, plan, sized = worst_plan_bytes(ROOT, demo1_role_names(), PRESENCE_GUARDS)
        largest = "\n".join(f"{size:>8} {where}" for size, where in sized[:8])
        self.assertGreater(len(sized), 5, "the walk found no copied file")
        self.assertLessEqual(
            total,
            SHOWN_DIFF_BUDGET,
            f"{total} bytes of diff are shown in {plan}; the largest:\n{largest}",
        )

    def test_each_guarded_role_has_its_copies_guarded_and_listed(self) -> None:
        names = demo1_role_names()
        sources = copy_sources(ROOT, names, PRESENCE_GUARDS)
        for role, condition in PRESENCE_GUARDS.items():
            self.assertIn(role, names)
            vendored = [
                (where, guarded)
                for _size, where, guarded, _off in sources
                if where.startswith(f"{role}:") and VENDORED_TREE in where
            ]
            self.assertTrue(vendored, f"{role} copies no vendored file")
            unguarded = [where for where, guarded in vendored if not guarded]
            self.assertEqual([], unguarded, f"not held by `when: {condition}`")

    def test_a_vendored_file_is_shown_by_its_digest_and_never_by_its_diff(self) -> None:
        for host, playbook in (("demo1", DEMO1), ("app1", APP1)):
            names = playbook_role_names(playbook)
            self.assertEqual(
                [],
                vendored_diffed_in_full(ROOT, names, PRESENCE_GUARDS),
                f"{host}: a vendored file is copied with its diff shown, and the plan is the "
                "size of the file twice over: set diff: false, and show it by size and sha256",
            )
            self.assertGreater(digest_lines(ROOT, names, PRESENCE_GUARDS), 20)
        for role in PRESENCE_GUARDS:
            self.assertEqual([], digest_report_problems(ROOT, role))

    def test_a_vendored_file_copied_with_its_diff_shown_is_found(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            for diff, expected in (
                ("  diff: false\n", []),
                ("", ["kept:ansible/roles/kept/files/ghost-platform/a.js"]),
            ):
                root = _vendored_role(Path(raw).resolve() / f"d{len(diff)}", diff)
                self.assertEqual(expected, vendored_diffed_in_full(root, ["kept"], {"kept": "x"}))

    def test_a_report_that_is_missing_or_reads_as_a_secret_is_found(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            fine = "'{{ item.item.path }} {{ item.stat.size }} bytes sha256 {{ item.item.sha256 }}'"
            cases = {
                "good": (fine, 0),
                "none": (None, 1),
                "a colon after the file": (
                    "'{{ item.item.path }}: {{ item.stat.size }} sha256 {{ item.item.sha256 }}'",
                    1,
                ),
                "an equals sign": (
                    "'{{ item.item.path }}={{ item.stat.size }} sha256 {{ item.item.sha256 }}'",
                    1,
                ),
            }
            for name, (msg, count) in cases.items():
                with self.subTest(case=name):
                    role = _vendored_role(
                        root / name.replace(" ", "_"), "", msg, "operatorToken.js"
                    )
                    self.assertEqual(count, len(digest_report_problems(role, "kept")))

    def test_the_held_plans_and_the_stress_plans_are_counted_by_their_own_rules(self) -> None:
        # guarded 20,000; other roles 60,000 and 40,000. Held: first plan 100,000, bump with the
        # largest role 80,000. Stress: bump with the two largest 120,000, rewrite (double the
        # guarded with the largest) 100,000.
        with tempfile.TemporaryDirectory() as raw:
            root = _synthetic_roles(
                Path(raw).resolve(),
                (("big", 60_000, None), ("mid", 40_000, None), ("kept", 20_000, "kept_dir.exists")),
            )
            held, stress, _sized = plan_models(
                root, ["big", "mid", "kept"], {"kept": "kept_dir.exists"}
            )
            self.assertEqual(
                [100_000, 80_000], [size for size, _which in held], "the plans held to the budget"
            )
            self.assertEqual([120_000, 100_000], [size for size, _which in stress])

    def test_a_rewrite_of_the_guarded_files_is_counted_at_twice_their_size(self) -> None:
        # guarded 80,000 and one other role of 120,000: the stress rewrite is 2 x 80,000 + 120,000.
        with tempfile.TemporaryDirectory() as raw:
            root = _synthetic_roles(
                Path(raw).resolve(),
                (("big", 120_000, None), ("kept", 80_000, "kept_dir.exists")),
            )
            guards = {"kept": "kept_dir.exists"}
            _held, stress, _sized = plan_models(root, ["big", "kept"], guards)
            self.assertEqual(
                (280_000, "a rewrite of the guarded files with one other role"), stress[1]
            )
            # Over the budget of 250,000, only the rewrite is a stress plan over it.
            self.assertEqual(
                frozenset({"a rewrite of the guarded files with one other role"}),
                stress_over_budget(root, ["big", "kept"], guards, 250_000),
            )

    def test_no_stress_plan_is_over_the_budget(self) -> None:
        # A plan over the cap is withheld from the approver: the stress plans are held as well.
        for host, playbook in (("demo1", DEMO1), ("app1", APP1)):
            over = stress_over_budget(ROOT, playbook_role_names(playbook), PRESENCE_GUARDS)
            self.assertEqual(frozenset(), over, f"{host}: the stress plans over the cap")

    def test_a_rewrite_of_a_non_guarded_role_is_counted_once(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = _synthetic_roles(
                Path(raw).resolve(), (("big", 60_000, None), ("mid", 40_000, None))
            )
            sources = shown_diff_sources(root, ["big", "mid"], {})
            # Five files of 20,000 bytes, each counted once: not once per plan model.
            self.assertEqual(5, len(sources))
            total, which, _sized = worst_plan_bytes(root, ["big", "mid"], {})
            self.assertEqual(100_000, total)
            self.assertEqual("a fresh host's first plan", which)

    def test_a_fresh_host_without_the_guard_counts_every_copy_as_new(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = _synthetic_roles(
                Path(raw).resolve(),
                (("big", 120_000, None), ("kept", 80_000, "kept_dir.exists")),
            )
            # The guard not declared: both roles are fresh, and the first plan is their sum.
            self.assertEqual(200_000, worst_plan_bytes(root, ["big", "kept"], {})[0])

    def test_app1_runs_the_same_bundler_and_its_plan_is_inside_the_budget(self) -> None:
        names = playbook_role_names(APP1)
        self.assertIn("export_bundler", names)
        # A role only app1 lists proves the walk reads app1's playbook, not demo1's.
        self.assertIn("deploy_verifier", names)
        self.assertNotIn("deploy_verifier", demo1_role_names())
        guarded = [
            where
            for _size, where, is_guarded, _off in copy_sources(ROOT, names, PRESENCE_GUARDS)
            if is_guarded
        ]
        self.assertTrue(any(where.startswith("export_bundler:") for where in guarded))
        total, plan, sized = worst_plan_bytes(ROOT, names, PRESENCE_GUARDS)
        largest = "\n".join(f"{size:>8} {where}" for size, where in sized[:8])
        self.assertLessEqual(
            total,
            SHOWN_DIFF_BUDGET,
            f"app1: {total} bytes of diff are shown in {plan}; the largest:\n{largest}",
        )

    def test_the_budget_is_the_plan_job_cap(self) -> None:
        # A budget above the cap lets a plan pass here that the gated apply withholds.
        self.assertEqual(
            PLAN_JOB_CAP_BYTES,
            SHOWN_DIFF_BUDGET,
            "SHOWN_DIFF_BUDGET must equal the plan job's cap per host",
        )

    def test_export_bundler_is_the_last_role_demo1_lists(self) -> None:
        """Order is asserted for demo1 only.

        demo1.yml gives the reason: export_bundler is last of all, after the roles that place the
        files its promotion runs. The guard and the budget's model read demo1 with the bundler last.
        app1 lists the bundler 14th of 16 and nothing here shows it needs a place, so app1's order
        is not asserted and this test does not claim one.
        """
        self.assertEqual("export_bundler", demo1_role_names()[-1])

    def test_a_source_over_the_ansible_limit_is_not_counted(self) -> None:
        _total, sized = shown_diff_bytes(ROOT, demo1_role_names())
        self.assertTrue(all(size <= ANSIBLE_DIFF_LIMIT for size, _ in sized))
        self.assertFalse(any(where.endswith("pull_trigger.py") for _, where in sized))


if __name__ == "__main__":
    unittest.main()
