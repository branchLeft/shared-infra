"""Record, and check, ansible/checks/return_never_sample.json from git history and the old code.

    python3 ansible/checks/return_never_record.py --base SHA --pairs 250 --out FILE
    python3 ansible/checks/return_never_record.py --check FILE

The sample is what the rules of the commit ``--base`` decided for the last ``--pairs`` adjacent
first-parent commit pairs ending at it. ``--out`` writes it; ``--check`` records it again in
memory from the base and pair count the file names, and exits 1 with the first differing line if
the file is not byte for byte what the recorder gives. The output is deterministic: fixed order,
sorted lists, no clock. The recorder never imports the checkout's own risk_class.py: it unpacks
``ansible/checks`` and ``ansible/tools`` of the base commit into a temporary directory and runs
the rules found there, so what is recorded is what the base decided, whatever main holds now.

See risk_class.md, "The never-list". It needs a clone with the base commit and the pair commits
(a shallow checkout lacks them); test_return_never_record.py makes a full clone when it is shallow.
"""

from __future__ import annotations

import argparse
import difflib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from types import ModuleType
from typing import cast

SCHEMA = "return_never_sample"
VERSION = 2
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


def about(base: str, pairs: int) -> list[str]:
    """Return the explanation that stands at the top of the file, one sentence to a line."""
    return [
        "Generated file. Never edit it by hand: test_return_never_record.py records it again"
        " and fails on any difference.",
        "What it is: the decisions the rules of commit base made, before the never-list replaced"
        f" the role lists, for the last {pairs} adjacent first-parent commit pairs ending at base.",
        "test_return_never_equality.py judges the same inputs with the rules in the checkout"
        " and fails on any decision that differs.",
        "pairs: one line per pair of adjacent commits: [host-less class, one class letter per host"
        " in hosts order, the changed paths under ansible/ and .github/ that reach a host];"
        " commits holds the 12-character commit ids, oldest first.",
        "probes: for each role at base, one class letter per entry of kinds, for a path of that"
        " kind in the role. path_probes: the same for single paths."
        " Letters: e empty, p proof, u unprovable.",
        "applied: the roles each host applied at base.",
        f"Record it: python3 {SCRIPT} --base {base} --pairs {pairs} --out {DEFAULT_OUT}",
        f"Check it: python3 {SCRIPT} --check {DEFAULT_OUT}",
        "Re-recording is legitimate only when the owner has approved a change of what is returned"
        " automatically; the new file is that approval, so it goes in the same pull request as"
        " the change. Name as base the commit before the change.",
    ]


def _load_base_code(repo: Path, base: str, into: Path) -> ModuleType:
    """Unpack ansible/checks and ansible/tools of ``base`` into ``into`` and import risk_class."""
    data = _git(repo, "archive", "--format=tar", base, "ansible/checks", "ansible/tools")
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archive.extractall(into, filter="data")
    sys.path.insert(0, str(into / "ansible" / "checks"))
    for name in ("risk_class", "skipped_reach", "return_never"):
        sys.modules.pop(name, None)
    import importlib

    return importlib.import_module("risk_class")


def _letters(classes: list[str]) -> str:
    return "".join(LETTERS[found] for found in classes)


def record(repo: Path, base: str, pairs: int) -> str:
    """Return the text of the sample for ``base`` and ``pairs`` pairs, from ``repo``'s history.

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
        rc = _load_base_code(repo, full, Path(scratch))
        list_text = _git(repo, "show", f"{full}:ansible/checks/risk_class.json").decode()
        if hasattr(rc, "NEVER_PATH"):
            never_text = _git(repo, "show", f"{full}:{rc.NEVER_PATH}").decode()
            rules = rc.load_rules(list_text, never_text)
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
    return render(full, pairs, [sha[:SHORT] for sha in chain], applied, probes, path_probes, rows)


def render(
    base: str,
    pairs: int,
    commits: list[str],
    applied: dict[str, list[str]],
    probes: dict[str, str],
    path_probes: dict[str, str],
    rows: list[str],
) -> str:
    """Return the file text: one record to a line, in a fixed order."""

    def one(value: object) -> str:
        return json.dumps(value, separators=(",", ":"))

    def block(name: str, mapping: dict[str, str] | dict[str, list[str]]) -> list[str]:
        entries = [f"{one(key)}:{one(mapping[key])}" for key in sorted(mapping)]
        return [f'"{name}":{{', ",\n".join(entries), "},"]

    lines = ["{", f'"about":[\n{",\n".join(one(line) for line in about(base, pairs))}\n],']
    lines += [f'"schema":{one(SCHEMA)},', f'"version":{VERSION},', f'"base":{one(base)},']
    lines += [f'"pair_count":{pairs},', f'"hosts":{one(list(HOSTS))},']
    lines += [f'"kinds":{one(list(KINDS))},', f'"commits":{one(commits)},']
    lines += block("applied", applied) + block("probes", probes) + block("path_probes", path_probes)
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


def header(text: str) -> tuple[str, int]:
    """Return the base commit and the pair count that the file names.

    Raises:
        RecordError: the file does not name them.
    """
    document = parse(text)
    base, count = document.get("base"), document.get("pair_count")
    if not isinstance(base, str) or not isinstance(count, int):
        message = "the sample does not name its base and its pair count"
        raise RecordError(message)
    return base, count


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
    parser.add_argument("--out", type=Path, help="write the sample here")
    parser.add_argument("--check", type=Path, help="record again and compare with this file")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args(argv)
    try:
        if args.check is not None:
            committed = args.check.read_text(encoding="utf-8")
            base, count = header(committed)
            found = difference(committed, record(args.repo, base, count))
            if found:
                print(f"{args.check} is not what the recorder gives for {base[:SHORT]}:\n{found}")
                return 1
            print(f"{args.check} is exactly what the recorder gives for {base[:SHORT]}")
            return 0
        if args.base is None or args.out is None:
            parser.error("give --base and --out, or --check")
        args.out.write_text(record(args.repo, args.base, args.pairs), encoding="utf-8")
    except RecordError as error:
        print(f"cannot record: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
