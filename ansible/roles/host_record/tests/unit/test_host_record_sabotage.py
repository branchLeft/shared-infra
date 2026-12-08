"""Sabotage tests: each control is broken, alone, in a copy of the program's source.

A probe must say yes of the real program and no of the copy, so a control nothing tests fails here.
"""

import io
import os
import sys
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path
from types import ModuleType

import host_record as hr

Sections = dict[str, dict[str, dict[str, str]]]
Collector = Callable[[], dict[str, dict[str, str]]]
SOURCE = Path(hr.__file__).read_text(encoding="utf-8")
COMMIT = "c" * 40


def mutant(old: str, new: str) -> ModuleType:
    """The program's source with `old` replaced once by `new`, loaded as its own module.

    Raises:
        AssertionError: `old` is not in the program, so nothing would be broken.
    """
    if old not in SOURCE:
        message = f"the text to break is not in the program: {old!r}"
        raise AssertionError(message)
    name = "host_record_mutant"
    module = ModuleType(name)
    module.__file__ = name
    sys.modules[name] = module
    try:
        exec(compile(SOURCE.replace(old, new, 1), name, "exec"), module.__dict__)  # noqa: S102
    finally:
        del sys.modules[name]
    return module


def blank(program: ModuleType) -> Sections:
    return {name: {} for name in program.SECTION_ORDER}


def answering(sections: Sections, name: str) -> Collector:
    return lambda: sections[name]


def probe_links_in_a_parent_path_are_refused(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "real").mkdir()
        (root / "link").symlink_to(root / "real")
        try:
            descriptor = program.open_parent(str(root / "link" / "x"))
        except program.Failure:
            return True
        if descriptor is not None:
            os.close(descriptor[0])
        return False


def probe_a_linked_directory_is_listed_and_never_entered(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "managed").mkdir()
        (root / "outside").mkdir()
        (root / "outside" / "secret").write_text("x", encoding="utf-8")
        (root / "managed" / "link").symlink_to(root / "outside")
        try:
            section = program.collect_files([str(root / "managed")])
        except Exception:  # noqa: BLE001 (a crash is a different answer from the right one)
            return False
        return sorted(section) == [str(root / "managed"), str(root / "managed" / "link")]


def probe_a_difference_exits_one(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        config = program.Config(
            state_dir=str(Path(tmp).resolve() / "s"),
            declaration_dir=str(Path(tmp).resolve() / "d"),
            owner_uid=os.geteuid(),
        )
        before = blank(program)
        after = blank(program)
        after["units"] = {"a.timer": {"active": "active", "enabled": "enabled"}}

        def factory(sections: Sections) -> Callable[[Sequence[str]], dict[str, Collector]]:
            return lambda _dirs: {name: answering(sections, name) for name in sections}

        program.command_record(config, COMMIT, factory(before))
        out = io.StringIO()
        code = program.command_compare(config, COMMIT, factory(after), out)
        return bool(code == 1 and out.getvalue() == "added unit a.timer\n")


def probe_a_crashing_collector_is_a_failure(program: ModuleType) -> bool:
    def crash() -> dict[str, dict[str, str]]:
        message = "boom"
        raise RuntimeError(message)

    collectors: dict[str, Collector] = {name: dict for name in program.SECTION_ORDER}
    collectors["ports"] = crash
    try:
        program.collect_sections(collectors)
    except program.Failure:
        return True
    except Exception:  # noqa: BLE001 (the wrong kind of failure is the answer being tested)
        return False
    return False


def probe_a_record_is_written_root_only(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        config = program.Config(state_dir=str(Path(tmp).resolve() / "s"), owner_uid=os.geteuid())
        sections = blank(program)
        program.write_record(config, program.Record(COMMIT, (), sections))
        return bool((Path(tmp).resolve() / "s" / f"{COMMIT}.json").stat().st_mode & 0o777 == 0o600)


def probe_a_record_others_can_read_is_refused(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        config = program.Config(state_dir=str(Path(tmp).resolve() / "s"), owner_uid=os.geteuid())
        sections = blank(program)
        program.write_record(config, program.Record(COMMIT, (), sections))
        (Path(tmp).resolve() / "s" / f"{COMMIT}.json").chmod(0o644)
        try:
            program.read_record(config, COMMIT)
        except program.Failure:
            return True
        return False


def probe_ephemeral_ports_are_left_out(program: ModuleType) -> bool:
    rows = ("0100007F:B000", "0100007F:0016")
    table = "header\n" + "".join(
        f" {n}: {row} 00000000:0000 0A 0:0\n" for n, row in enumerate(rows)
    )
    return list(program.ports_section("tcp", table)) == ["tcp 127.0.0.1:22"]


def probe_an_added_name_is_reported(program: ModuleType) -> bool:
    before = blank(program)
    after = blank(program)
    after["packages"] = {"p:all": {"version": "1"}}
    return bool(program.diff_sections(before, after) == ["added package p:all"])


def probe_a_missing_name_is_reported(program: ModuleType) -> bool:
    before = blank(program)
    before["packages"] = {"p:all": {"version": "1"}}
    after = blank(program)
    return bool(program.diff_sections(before, after) == ["missing package p:all"])


def probe_a_hash_is_never_printed(program: ModuleType) -> bool:
    entry = {"group": "g", "mode": "0644", "owner": "o", "type": "file", "sha256": "1" * 64}
    before = blank(program)
    after = blank(program)
    before["files"] = {"/etc/x": entry}
    after["files"] = {"/etc/x": {**entry, "sha256": "2" * 64}}
    return bool(program.diff_sections(before, after) == ["changed file /etc/x content"])


# What each control is, the one change that breaks it, and the probe that must notice.
CONTROLS: tuple[tuple[str, str, str, Callable[[ModuleType], bool]], ...] = (
    (
        "no link is followed while opening a path",
        "os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC",
        "os.O_DIRECTORY | os.O_CLOEXEC",
        probe_links_in_a_parent_path_are_refused,
    ),
    (
        "a linked directory is recorded as a link and not entered",
        "info = entry.stat(follow_symlinks=False)",
        "info = entry.stat(follow_symlinks=True)",
        probe_a_linked_directory_is_listed_and_never_entered,
    ),
    (
        "any difference makes the exit status one",
        "return 1 if lines else 0",
        "return 0",
        probe_a_difference_exits_one,
    ),
    (
        "a collector that crashes is a failure",
        "except Exception as error:  # noqa: BLE001 (any crash is a failed run, never a clean one)",
        "except KeyError as error:  # noqa: BLE001",
        probe_a_crashing_collector_is_a_failure,
    ),
    (
        "a record is written with mode 0600",
        "os.fchmod(handle.fileno(), 0o600)",
        "os.fchmod(handle.fileno(), 0o644)",
        probe_a_record_is_written_root_only,
    ),
    (
        "a record that others can read is refused",
        'or info.st_mode & 0o077\n            ):\n                fail("the record is not',
        '\n            ):\n                fail("the record is not',
        probe_a_record_others_can_read_is_refused,
    ),
    (
        "ephemeral ports are left out",
        "port < EPHEMERAL_PORT",
        "port < 70000",
        probe_ephemeral_ports_are_left_out,
    ),
    (
        "an added name is reported",
        'lines.append(f"added {_noun(name, new[key])} {shown}")',
        "pass",
        probe_an_added_name_is_reported,
    ),
    (
        "a missing name is reported",
        'lines.append(f"missing {_noun(name, old[key])} {shown}")',
        "pass",
        probe_a_missing_name_is_reported,
    ),
    (
        "a changed file's hash is never printed",
        'lines.append(f"changed {noun} {shown} content")',
        'lines.append(f"changed {noun} {shown} content {new[key][attr]}")',
        probe_a_hash_is_never_printed,
    ),
)


class EachControlIsTested(unittest.TestCase):
    def test_every_probe_passes_on_the_real_program(self) -> None:
        for name, _old, _new, probe in CONTROLS:
            with self.subTest(control=name):
                self.assertTrue(probe(hr), f"the probe for '{name}' fails on the real program")

    def test_every_probe_goes_red_when_its_control_is_broken(self) -> None:
        for name, old, new, probe in CONTROLS:
            with self.subTest(control=name):
                self.assertFalse(
                    probe(mutant(old, new)),
                    f"breaking '{name}' left its probe green: the control is not tested",
                )

    def test_a_mutant_that_changes_nothing_is_not_mistaken_for_a_break(self) -> None:
        self.assertTrue(
            probe_a_difference_exits_one(
                mutant("return 1 if lines else 0", "return 1 if lines else 0")
            )
        )


if __name__ == "__main__":
    unittest.main()
