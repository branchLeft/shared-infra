"""Record, and check, ansible/checks/return_never_sample.json from git history and the rules.

    python3 ansible/checks/return_never_record.py --base SHA --pairs 250 --rules RULES --out FILE
    python3 ansible/checks/return_never_record.py --check FILE

The sample is what the rules decided for the last ``--pairs`` adjacent first-parent commit pairs
ending at ``--base``, a commit of main. ``--rules`` names whose rules decide: a commit (its own
``ansible/checks`` and ``ansible/tools`` are unpacked with git and run, so the decisions are that
commit's) or ``checkout`` (the rules of the checkout the script is in: the one a pull request that
changes what is returned records, so the file and the change are one commit). ``--out`` writes the
sample; ``--check`` records it again in memory from the base, pair count and rules the file names
and exits 1 with the first differing lines unless the file is byte for byte what the recorder
gives. The output is deterministic: fixed order, sorted lists, no clock.

See risk_class.md, "The never-list". It needs a clone with the full history (the base and the
pair commits; a shallow checkout lacks them) and the tools environment the other checks use
(ruamel.yaml). test_return_never_record.py clones origin when the checkout is shallow.
"""

from __future__ import annotations

import argparse
import difflib
import importlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import cast

SCHEMA = "return_never_sample"
VERSION = 4
HOSTS = ("app1", "appt1", "db1", "dbt1", "demo1", "edge1", "edget", "ops1")
LETTERS = {"empty": "e", "proof": "p", "unprovable": "u"}
KINDS = (
    "tasks/main.yml",
    "templates/x.j2",
    "files/x.conf",
    "defaults/main.yml",
    "vars/main.yml",
    "handlers/main.yml",
    "meta/main.yml",
    "library/m.py",
    "README.md",
    "pyproject.toml",
    "molecule/default/converge.yml",
    "Makefile",
)
PATH_PROBES = (
    "ansible/trust/app1.yml",
    "ansible/playbooks/includes/require_signers.yml",
    ".github/workflows/ci.yml",
    "ansible/roles/pull_trigger/files/pull_trigger.py",
    "ansible/checks/risk_class.py",
    "ansible/checks/risk_class.json",
)
KEPT_ROOTS = ("ansible/", ".github/")
CHECKOUT = "checkout"
CODE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = "ansible/checks/return_never_sample.json"
SHORT = 12
SCRIPT = "ansible/checks/return_never_record.py"


class RecordError(RuntimeError):
    """The sample cannot be recorded: a commit is missing or the base code cannot be run."""


def _git(repo: Path, *args: str) -> bytes:
    done = subprocess.run(  # noqa: S603 - fixed git arguments
        ["git", "-C", str(repo), *args],  # noqa: S607
        capture_output=True,
        check=False,
    )
    if done.returncode != 0:
        message = f"git {' '.join(args[:2])} failed: {done.stderr.decode(errors='replace')[:300]}"
        raise RecordError(message)
    return done.stdout


def about(base: str, pairs: int, rules: str) -> list[str]:
    """Return the explanation that stands at the top of the file, one sentence to a line."""
    return [
        "Generated file. Never edit it by hand: test_return_never_record.py records it again"
        " and fails on any difference.",
        "What it is: the class the rules named by rules gave, host-less and for each host, to"
        f" the last {pairs} adjacent first-parent commit pairs ending at base, a commit of main."
        " rules is a commit (its own code is run) or checkout (the rules of the commit this file"
        " is committed with).",
        "test_return_never_equality.py judges the same inputs with the rules in the checkout"
        " and fails on any decision that differs.",
        "pairs: one line per pair of adjacent commits: [host-less class, one class letter per host"
        " in hosts order, the changed paths under ansible/ and .github/ that reach a host];"
        " commits holds the 12-character commit ids, oldest first.",
        "probes: for each role at base, one class letter per entry of kinds, for a path of that"
        " kind in the role. path_probes: the same for single paths."
        " Letters: e empty, p proof, u unprovable.",
        "role_files and file_classes: for each role of the never-list, every file the role puts on"
        " a host at base, and one class letter for each, in the same order.",
        "links and outside_probes: each tracked link of a role that leads outside ansible/, and a"
        " path under each target, judged with those links read: a path is judged as the role that"
        " holds the link is.",
        "applied: the roles each host applied at base.",
        f"Record it: python3 {SCRIPT} --base {base} --pairs {pairs} --rules {rules}"
        f" --out {DEFAULT_OUT}",
        f"Check it: python3 {SCRIPT} --check {DEFAULT_OUT}",
        "Needs a clone with the full history of the repository (base and its pairs; a shallow"
        " checkout lacks them) and the tools environment of the other checks (ruamel.yaml).",
        "Re-record only when the owner has approved a change of what is returned automatically."
        " In the pull request that makes the change: change the lists, run the Record command"
        " with --rules checkout and the same --base, and commit the file with the change."
        " The diff of this file lists every decision that changed; merging it is the approval."
        " Do not name the commit before the change as rules: that records the old decisions"
        " and the equality test stays red.",
        "base stays reachable because it is a commit of main: main only moves forward (no forced"
        " push), the pull request CI checks out the full history, and a clone of origin has it."
        " Never name a commit of the pull request itself as base.",
    ]


def _load_rules_code(repo: Path, rules: str, into: Path) -> ModuleType:
    """Import risk_class from commit ``rules`` (unpacked into ``into``) or from this checkout."""
    if rules == CHECKOUT:
        sys.path.insert(0, str(CODE_ROOT / "ansible" / "checks"))
        return importlib.import_module("risk_class")
    data = _git(repo, "archive", "--format=tar", rules, "ansible/checks", "ansible/tools")
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(into, filter="data")
    sys.path.insert(0, str(into / "ansible" / "checks"))
    for name in ("risk_class", "skipped_reach", "return_never"):
        sys.modules.pop(name, None)
    return importlib.import_module("risk_class")


def _full(repo: Path, commit: str) -> str:
    """Return the full id of ``commit``, which must be in ``repo``."""
    return _git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()


def _letters(classes: list[str]) -> str:
    return "".join(LETTERS[found] for found in classes)


def record(repo: Path, base: str, pairs: int, rules_from: str = CHECKOUT) -> str:
    """Return the text of the sample for ``base`` and ``pairs`` pairs, from ``repo``'s history.

    ``rules_from`` is a commit whose rules decide, or ``checkout``.

    Raises:
        RecordError: ``base`` or a pair commit is missing from ``repo``, or the code at ``base``
            cannot be run.
    """
    full = _git(repo, "rev-parse", "--verify", f"{base}^{{commit}}").decode().strip()
    chain = _git(repo, "rev-list", "--first-parent", f"-{pairs + 1}", full).decode().split()
    if len(chain) != pairs + 1:
        message = f"{full} has {len(chain) - 1} first-parent pairs behind it, not {pairs}"
        raise RecordError(message)
    chain.reverse()
    with tempfile.TemporaryDirectory() as scratch:
        code = CHECKOUT if rules_from == CHECKOUT else _full(repo, rules_from)
        rc = _load_rules_code(repo, code, Path(scratch))

        def listed(path: str) -> str:
            if code == CHECKOUT:
                return (CODE_ROOT / path).read_text(encoding="utf-8")
            return _git(repo, "show", f"{code}:{path}").decode()

        list_text = listed(rc.LIST_PATH)
        if hasattr(rc, "NEVER_PATH"):
            rules = rc.load_rules(list_text, listed(rc.NEVER_PATH))
        else:
            rules = rc.load_rules(list_text)
        roles = sorted(rc._older_roles(repo, full))  # noqa: SLF001
        older_roles = frozenset(roles)
        applied = {host: sorted(rc.host_applies(repo, host, full, full).roles) for host in HOSTS}

        def host_class(paths: list[str], host: str) -> str:
            roles_here = frozenset(applied[host])
            applies = rc.HostApplies(
                host,
                roles_here,
                {f"ansible/roles/{role}": "its directory" for role in sorted(roles_here)},
                "",
                applied_older=roles_here,
                applied_newer=roles_here,
                unresolved=(),
                whole_role_reads=False,
            )
            return cast(
                "str", rc.host_verdict(paths, rules, older_roles, rc.NO_OUTSIDE, applies).cls
            )

        def hostless(paths: list[str]) -> str:
            return cast("str", rc.verdict(paths, rules, older_roles).cls)

        probes = {
            role: _letters([hostless([f"ansible/roles/{role}/{kind}"]) for kind in KINDS])
            for role in roles
        }
        path_probes = {path: _letters([hostless([path])]) for path in PATH_PROBES}
        files = _role_files(repo, full, rc, rules)
        file_classes = {
            role: _letters([hostless([f"ansible/roles/{role}/{name}"]) for name in names])
            for role, names in files.items()
        }
        links = _outside_links(repo, full, rc)
        outside = rc.Outside(links=tuple(rc.Link(link, target) for link, target in links.items()))
        tracked = frozenset(name for _mode, _sha, name in rc._tree(repo, full))  # noqa: SLF001
        outside_probes = {
            probe: _letters([rc.verdict([probe], rules, older_roles, outside).cls])
            for probe in sorted(
                {target if target in tracked else f"{target}/probe" for target in links.values()}
            )
        }
        rows: list[str] = []
        for older, newer in zip(chain, chain[1:], strict=False):
            raw = _git(
                repo, "diff", "--no-renames", "--no-ext-diff", "--name-only", "-z", older, newer
            )
            names = sorted(part.decode() for part in raw.split(b"\0") if part)
            paths = [
                name
                for name in names
                if name.startswith(KEPT_ROOTS) and rc.host_reaching(name, rules)
            ]
            hosts = _letters([host_class(paths, host) for host in HOSTS])
            rows.append(
                json.dumps([_letters([hostless(paths)]), hosts, paths], separators=(",", ":"))
            )
    return render(
        full,
        pairs,
        code,
        [sha[:SHORT] for sha in chain],
        applied,
        probes,
        path_probes,
        rows,
        Listing(files, file_classes, links, outside_probes),
    )


@dataclass(frozen=True)
class Listing:
    """The per-file part of the sample: the files of the listed roles, and the outside links."""

    role_files: dict[str, list[str]]
    file_classes: dict[str, str]
    links: dict[str, str]
    outside_probes: dict[str, str]


def _role_files(repo: Path, base: str, rc: ModuleType, rules: object) -> dict[str, list[str]]:
    """Return, for each role of the never-list, the files it puts on a host at ``base``.

    A file is below the role's directory and reaches a host by name (the rule of
    ``host_reaching``); a tracked link counts as the file it stands for.
    """
    named = rules.never.roles if hasattr(rules, "never") else rules.never_roles  # type: ignore[attr-defined]
    found: dict[str, list[str]] = {role: [] for role in sorted(named)}
    for _mode, _sha, name in rc._tree(repo, base):  # noqa: SLF001
        parts = name.split("/")
        if len(parts) >= 5 and name.startswith("ansible/roles/") and parts[2] in found:
            if rc.host_reaching(name, rules):
                found[parts[2]].append("/".join(parts[3:]))
    return {role: sorted(names) for role, names in found.items() if names}


def _outside_links(repo: Path, base: str, rc: ModuleType) -> dict[str, str]:
    """Return each link of a role at ``base`` that leads outside ansible/, with its target."""
    return {
        link.path: link.target
        for link in rc.read_links(repo, base)
        if link.target is not None
        and link.path.startswith("ansible/roles/")
        and not link.target.startswith("ansible/")
    }


def render(
    base: str,
    pairs: int,
    rules: str,
    commits: list[str],
    applied: dict[str, list[str]],
    probes: dict[str, str],
    path_probes: dict[str, str],
    rows: list[str],
    listing: Listing,
) -> str:
    """Return the file text: one record to a line, in a fixed order."""

    def one(value: object) -> str:
        return json.dumps(value, separators=(",", ":"))

    def block(name: str, mapping: dict[str, str] | dict[str, list[str]]) -> list[str]:
        entries = [f"{one(key)}:{one(mapping[key])}" for key in sorted(mapping)]
        return [f'"{name}":{{', ",\n".join(entries), "},"]

    lines = ["{", f'"about":[\n{",\n".join(one(line) for line in about(base, pairs, rules))}\n],']
    lines += [f'"schema":{one(SCHEMA)},', f'"version":{VERSION},', f'"base":{one(base)},']
    lines += [f'"pair_count":{pairs},', f'"rules":{one(rules)},', f'"hosts":{one(list(HOSTS))},']
    lines += [f'"kinds":{one(list(KINDS))},', f'"commits":{one(commits)},']
    lines += block("applied", applied) + block("probes", probes) + block("path_probes", path_probes)
    lines += block("role_files", listing.role_files) + block("file_classes", listing.file_classes)
    lines += block("links", listing.links) + block("outside_probes", listing.outside_probes)
    lines += ['"pairs":[', ",\n".join(rows), "]", "}"]
    return "\n".join(lines) + "\n"


def parse(text: str) -> dict[str, object]:
    """Return the file's content as a document.

    Raises:
        RecordError: the text is not a JSON object.
    """
    document = json.loads(text)
    if not isinstance(document, dict):
        message = "the sample is not a JSON object"
        raise RecordError(message)
    return cast("dict[str, object]", document)


def header(text: str) -> tuple[str, int, str]:
    """Return the base commit, the pair count and the rules that the file names.

    Raises:
        RecordError: the file does not name them.
    """
    document = parse(text)
    base, count = document.get("base"), document.get("pair_count")
    rules = document.get("rules")
    if not isinstance(base, str) or not isinstance(count, int) or not isinstance(rules, str):
        message = "the sample does not name its base, its pair count and its rules"
        raise RecordError(message)
    return base, count, rules


def difference(committed: str, recorded: str) -> str:
    """Return the first differing lines of two texts, or an empty string when they are equal."""
    if committed == recorded:
        return ""
    diff = difflib.unified_diff(
        committed.splitlines(), recorded.splitlines(), "committed", "recorded", lineterm="", n=0
    )
    return "\n".join(list(diff)[:12])[:1500]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0] if __doc__ else None)
    parser.add_argument("--base", help="the commit whose rules are recorded")
    parser.add_argument("--pairs", type=int, default=250, help="how many adjacent pairs")
    parser.add_argument(
        "--rules",
        help="a commit whose rules decide, or checkout: the rules of this checkout (required with"
        " --out: no default, so a record always says whose rules it is)",
    )
    parser.add_argument("--out", type=Path, help="write the sample here")
    parser.add_argument("--check", type=Path, help="record again and compare with this file")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args(argv)
    try:
        if args.check is not None:
            committed = args.check.read_text(encoding="utf-8")
            base, count, rules = header(committed)
            found = difference(committed, record(args.repo, base, count, rules))
            if found:
                print(f"{args.check} is not what the recorder gives for {base[:SHORT]}:\n{found}")
                return 1
            print(f"{args.check} is exactly what the recorder gives for {base[:SHORT]}")
            return 0
        if args.base is None or args.out is None or args.rules is None:
            parser.error("give --base, --rules and --out, or --check")
        args.out.write_text(record(args.repo, args.base, args.pairs, args.rules), encoding="utf-8")
    except RecordError as error:
        print(f"cannot record: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
