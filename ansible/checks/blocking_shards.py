"""Say which container tests (harness shards) fail the required check, from one list.

See blocking_shards.comments.md, block 1.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from ci_select import NO_SHARD

LIST_FILE = Path(__file__).with_name("blocking_shards.json")
KEY = "blocking"


class ListError(Exception):
    """The list file or the matrix it is read against cannot be used."""


def read_list(path: Path = LIST_FILE) -> list[str]:
    """Return the blocking shard ids in the file, in file order.

    See blocking_shards.comments.md, block 2.

    Raises:
        ListError: The file is missing, is not JSON, or does not hold exactly one key.
    """
    try:
        document: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        message = f"{path.name} cannot be read as JSON: {error}"
        raise ListError(message) from error
    if not isinstance(document, dict) or set(document) != {KEY}:
        message = f"{path.name} must be one JSON object with the single key '{KEY}'"
        raise ListError(message)
    listed = document[KEY]
    if not isinstance(listed, list) or not all(isinstance(entry, str) for entry in listed):
        message = f"'{KEY}' in {path.name} must be a list of shard ids (strings)"
        raise ListError(message)
    return [str(entry) for entry in listed]


def problems(listed: Sequence[str], known: Sequence[str]) -> list[str]:
    """Return what is wrong with a list read against the shard ids that exist."""
    found = [f"unknown shard id: {entry!r}" for entry in listed if entry not in known]
    found += [
        f"duplicate shard id: {entry!r}" for entry in sorted(set(listed)) if listed.count(entry) > 1
    ]
    if list(listed) != sorted(listed):
        found.append("the list is not sorted (plain string order)")
    return found


def parse_matrix(text: str) -> list[dict[str, str]]:
    """Return the entries of a matrix document ({"include": [...]}).

    See blocking_shards.comments.md, block 3.

    Raises:
        ListError: The text is not a matrix of string-valued entries.
    """
    try:
        document: object = json.loads(text)
    except ValueError as error:
        message = f"the matrix is not JSON: {error}"
        raise ListError(message) from error
    include = document.get("include") if isinstance(document, dict) else None
    if not isinstance(include, list) or not all(
        isinstance(entry, dict) and isinstance(entry.get("name"), str) for entry in include
    ):
        message = "the matrix must be an object with an 'include' list of entries that have a name"
        raise ListError(message)
    return [{str(key): str(value) for key, value in entry.items()} for entry in include]


def matrix_lines(label: str, shards: Sequence[Mapping[str, str]]) -> list[str]:
    """Return the two output lines for one kind of shard."""
    chosen = list(shards) or [NO_SHARD]
    return [
        f"{label}={'true' if shards else 'false'}",
        f"{label}_matrix=" + json.dumps({"include": chosen}, separators=(",", ":")),
    ]


def selected_from(selection: str) -> list[dict[str, str]]:
    """Return the shards ci_select.py chose, from the output lines it printed.

    See blocking_shards.comments.md, block 4.

    Raises:
        ListError: The output has no ``matrix=`` line.
    """
    for line in selection.splitlines():
        if line.startswith("matrix="):
            entries = parse_matrix(line.removeprefix("matrix="))
            return [entry for entry in entries if entry.get("kind") != NO_SHARD["kind"]]
    message = "the selection has no matrix= line"
    raise ListError(message)


def lockout_gaps(
    listed: Sequence[str], every: Sequence[Mapping[str, str]], selected: Sequence[Mapping[str, str]]
) -> list[str]:
    """Return the listed shards a selected role or pattern leaves out of the selection.

    See blocking_shards.comments.md, block 6.
    """
    path_of = {shard["name"]: shard.get("path", "") for shard in every}
    chosen = {shard["name"] for shard in selected}
    chosen_paths = {shard.get("path", "") for shard in selected}
    return [name for name in listed if path_of.get(name, "") in chosen_paths and name not in chosen]


def main(argv: Sequence[str]) -> int:
    """Run ``validate`` or ``split``; return 1, with the reasons on stderr, when the list is bad."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    parser.add_argument("command", choices=("validate", "split"))
    parser.add_argument("--all-file", type=Path, required=True)
    parser.add_argument("--list-file", type=Path, default=LIST_FILE)
    parser.add_argument("--event", default="")
    parser.add_argument("--selection-file", type=Path, default=None)
    # Accepted and ignored: the workflow passes it until its advisory job is removed.
    parser.add_argument("--summary-file", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        every = parse_matrix(args.all_file.read_text(encoding="utf-8"))
        known = [shard["name"] for shard in every]
        listed = read_list(args.list_file)
        wrong = problems(listed, known)
        if wrong:
            for reason in wrong:
                print(f"{args.list_file.name}: {reason}", file=sys.stderr)
            return 1
        if args.command == "validate":
            print(f"{len(listed)} blocking shard id(s) of {len(known)} shard(s): all known.")
            return 0
        if args.selection_file is None:
            print("split needs --selection-file", file=sys.stderr)
            return 1
        selection = args.selection_file.read_text(encoding="utf-8")
        selected = selected_from(selection)
    except (ListError, OSError) as error:
        print(error, file=sys.stderr)
        return 1
    gaps = lockout_gaps(listed, every, selected)
    if gaps:
        for name in gaps:
            print(
                f"{args.list_file.name}: {name} is a lock-out shard of a role that is selected, "
                "and the selection leaves it out",
                file=sys.stderr,
            )
        return 1
    print(f"{args.event}: {len(selected)} blocking shard(s).", file=sys.stderr)
    # The workflow still reads the `advisory` outputs until its advisory job is removed, so they
    # are printed, empty. See blocking_shards.comments.md, block 5.
    for line in [*matrix_lines("blocking", selected), *matrix_lines("advisory", [])]:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
