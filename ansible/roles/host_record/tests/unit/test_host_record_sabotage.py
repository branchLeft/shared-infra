"""Sabotage tests: each control is broken, alone, in a copy of the program's source.

A probe must say yes of the real program and no of the copy, so a control nothing tests fails here.
A probe asks a question of the program and returns its answer. It never catches a crash of the
copy to turn it into "no": a broken control must make the answer wrong, so the test goes red by
assertion and names the control, not by an exception that only shows the code broke.
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import ModuleType
from unittest import mock

import host_record as hr

Sections = dict[str, dict[str, dict[str, str]]]
Collector = Callable[[], dict[str, dict[str, str]]]
SOURCE = Path(hr.__file__).read_text(encoding="utf-8")
COMMIT = "c" * 40
OTHER = "d" * 40


def mutant(*edits: tuple[str, str]) -> ModuleType:
    """The program's source with each `old` replaced once by its `new`, loaded as its own module.

    Raises:
        AssertionError: an `old` is not in the program exactly once, so the break is not what
            it says it is.
    """
    source = SOURCE
    for old, new in edits:
        if source.count(old) != 1:
            message = f"the text to break is not in the program exactly once: {old!r}"
            raise AssertionError(message)
        source = source.replace(old, new)
    name = "host_record_mutant"
    module = ModuleType(name)
    module.__file__ = name
    sys.modules[name] = module
    try:
        exec(compile(source, name, "exec"), module.__dict__)  # noqa: S102
    finally:
        del sys.modules[name]
    return module


def blank(program: ModuleType) -> Sections:
    return {name: {} for name in program.SECTION_ORDER}


def answering(sections: Sections, name: str) -> Collector:
    return lambda: sections[name]


def factory(sections: Sections) -> Callable[[Sequence[str]], dict[str, Collector]]:
    return lambda _dirs: {name: answering(sections, name) for name in sections}


@contextlib.contextmanager
def sandbox(program: ModuleType, *, keep: int = 10) -> Iterator[tuple[hr.Config, Path]]:
    """A config over a temporary store and declaration directory, and the directory holding them.

    The roots that hold the temporary directory (`/tmp` on Linux) are not forbidden here, so a
    test can declare a directory under it.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        declarations = root / "declared"
        declarations.mkdir(mode=0o755)
        declarations.chmod(0o755)
        outside = tuple(
            r
            for r in program.FORBIDDEN_ROOTS
            if not program._in_or_above(str(root), r)  # noqa: SLF001
        )
        config = program.Config(
            state_dir=str(root / "state"),
            declaration_dir=str(declarations),
            owner_uid=os.geteuid(),
            keep=keep,
        )
        with mock.patch.object(program, "FORBIDDEN_ROOTS", outside):
            yield config, root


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
        section = program.collect_files([str(root / "managed")])
        return bool(sorted(section) == [str(root / "managed"), str(root / "managed" / "link")])


def probe_a_difference_exits_one(program: ModuleType) -> bool:
    with sandbox(program) as (config, _root):
        before = blank(program)
        after = blank(program)
        after["units"] = {"a.timer": {"active": "active", "enabled": "enabled"}}
        program.write_record(config, program.Record(COMMIT, ("/etc/a/b",), before))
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
    except program.Failure as error:
        return "ports" in str(error)
    return False


def probe_a_crash_of_the_program_is_exit_two(program: ModuleType) -> bool:
    with sandbox(program) as (config, _root):
        err = io.StringIO()
        with mock.patch.object(program, "list_entries", side_effect=ValueError("x")):
            code = program.main(["list"], config=config, out=io.StringIO(), err=err)
        return bool(code == 2 and "ValueError" in err.getvalue())


def probe_a_record_is_written_root_only(program: ModuleType) -> bool:
    with sandbox(program) as (config, root):
        program.write_record(config, program.Record(COMMIT, ("/etc/a/b",), blank(program)))
        return bool((root / "state" / f"{COMMIT}.json").stat().st_mode & 0o777 == 0o600)


def probe_a_record_others_can_read_is_refused(program: ModuleType) -> bool:
    with sandbox(program) as (config, root):
        program.write_record(config, program.Record(COMMIT, ("/etc/a/b",), blank(program)))
        (root / "state" / f"{COMMIT}.json").chmod(0o644)
        try:
            program.read_record(config, COMMIT)
        except program.Failure:
            return True
        return False


def probe_ephemeral_ports_are_left_out(program: ModuleType) -> bool:
    rows = ("0100007F:B000", "0100007F:0016")
    table = "header\n" + "".join(
        f" {n}: {row} 00000000:0000 0A 0:0 00:0 0 0 0 {n + 1}\n" for n, row in enumerate(rows)
    )
    owners = {1: ["/system.slice/a.service"], 2: ["/system.slice/a.service"]}
    return list(program.ports_section("tcp", table, owners)) == ["tcp 127.0.0.1:22"]


def probe_a_port_only_a_system_service_owns_is_recorded(program: ModuleType) -> bool:
    table = "header\n 0: 0100007F:0016 00000000:0000 0A 0:0 00:0 0 0 0 7\n"
    login = {7: ["/user.slice/user-1000.slice/session-3.scope"]}
    system = {7: ["/system.slice/ssh.service"]}
    return bool(
        program.ports_section("tcp", table, login) == {}
        and list(program.ports_section("tcp", table, system)) == ["tcp 127.0.0.1:22"]
    )


def probe_a_login_s_user_service_is_not_a_system_service(program: ModuleType) -> bool:
    path = "/user.slice/user-1000.slice/user@1000.service/app.slice/x.service"
    return not program.owner_is_system_service(path) and program.owner_is_system_service(
        "/system.slice/x.service"
    )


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


def probe_an_upgraded_package_has_its_own_word(program: ModuleType) -> bool:
    before = blank(program)
    after = blank(program)
    before["packages"] = {"p:all": {"version": "1.0-1"}}
    after["packages"] = {"p:all": {"version": "1.0-2"}}
    return bool(program.diff_sections(before, after) == ["upgraded package p:all 1.0-1 -> 1.0-2"])


def probe_a_file_that_is_not_the_listed_one_is_refused(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "listed").write_text("a", encoding="utf-8")
        (root / "swapped").write_text("b", encoding="utf-8")
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            listed = os.lstat("listed", dir_fd=parent)
            try:
                program._digest(parent, "swapped", listed, "x")  # noqa: SLF001
            except program.Failure:
                return True
            return False
        finally:
            os.close(parent)


def probe_a_directory_that_is_not_the_listed_one_is_refused(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "listed").mkdir()
        (root / "swapped").mkdir()
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            listed = os.lstat("listed", dir_fd=parent)
            walk = program._Walk({}, program._Owners(), listed.st_dev, ())  # noqa: SLF001
            try:
                walk._into(parent, "swapped", listed, "/x/swapped", 0)  # noqa: SLF001
            except program.Failure:
                return True
            return False
        finally:
            os.close(parent)


def probe_a_forbidden_root_below_a_walked_directory_is_skipped(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "managed" / "store").mkdir(parents=True)
        (root / "managed" / "store" / "record").write_text("x", encoding="utf-8")
        (root / "managed" / "plain").write_text("x", encoding="utf-8")
        section = program.collect_files([str(root / "managed")], (str(root / "managed" / "store"),))
        return sorted(Path(key).name for key in section) == ["managed", "plain"]


def probe_the_entry_limit_comes_before_the_sort(program: ModuleType) -> bool:
    sorted_calls: list[int] = []

    def watching(items: object, **kwargs: object) -> object:
        sorted_calls.append(1)
        return sorted(items, **kwargs)  # type: ignore[call-overload]

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "managed").mkdir()
        for number in range(10):
            (root / "managed" / f"f{number}").write_text("x", encoding="utf-8")
        with (
            mock.patch.object(program, "MAX_ENTRIES", 3),
            mock.patch.object(program, "sorted", watching, create=True),
        ):
            try:
                program.collect_files([str(root / "managed")])
            except program.Failure:
                return not sorted_calls
        return False


def probe_a_file_over_the_size_bound_is_refused_by_name(program: ModuleType) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "managed").mkdir()
        (root / "managed" / "big").write_bytes(b"x" * 100)
        with mock.patch.object(program, "MAX_FILE_BYTES", 10):
            try:
                program.collect_files([str(root / "managed")])
            except program.Failure as error:
                return str(root / "managed" / "big") in str(error)
        return False


def probe_a_file_that_takes_too_long_is_refused_by_name(program: ModuleType) -> bool:
    ticks = iter(range(0, 10_000, 30))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "managed").mkdir()
        (root / "managed" / "slow").write_bytes(b"x" * 100)
        with (
            mock.patch.object(program, "_clock", lambda: float(next(ticks))),
            mock.patch.object(program, "CHUNK", 10),
        ):
            try:
                program.collect_files([str(root / "managed")])
            except program.Failure as error:
                return str(root / "managed" / "slow") in str(error)
        return False


def probe_a_parent_of_a_forbidden_root_is_refused(program: ModuleType) -> bool:
    return bool(
        not program.valid_directory("/var/lib")
        and program.valid_directory("/var/lib/branchleft")
        and not program.valid_directory("/var/lib/docker")
    )


def probe_a_host_that_never_settles_is_a_failure(program: ModuleType) -> bool:
    config = program.Config(settle_seconds=0.0, settle_poll=0.0)
    try:
        program.wait_until_settled(lambda: ("read", ["a.service"]), config, "the units")
    except program.Failure as error:
        return "a.service" in str(error)
    return False


def probe_a_unit_in_transition_is_busy(program: ModuleType) -> bool:
    blocks = [{"Id": "a.service", "ActiveState": "activating", "LoadState": "loaded"}]
    return bool(program.busy_units(blocks, []) == ["a.service"])


def probe_a_service_a_trigger_starts_is_idle(program: ModuleType) -> bool:
    states = {
        active: program.units_section(
            [
                {
                    "Id": "a.service",
                    "ActiveState": active,
                    "UnitFileState": "static",
                    "Type": "simple",
                    "TriggeredBy": "a.socket",
                }
            ]
        )["a.service"]["active"]
        for active in ("active", "inactive")
    }
    return states == {"active": "idle", "inactive": "idle"}


def probe_a_service_a_bus_name_starts_is_idle(program: ModuleType) -> bool:
    block = {"Id": "a.service", "UnitFileState": "static", "Type": "dbus", "BusName": "org.x.y"}
    return all(
        program.units_section([{**block, "ActiveState": active}])["a.service"]["active"] == "idle"
        for active in ("active", "inactive")
    )


def probe_an_on_demand_service_that_failed_is_still_failed(program: ModuleType) -> bool:
    block = {
        "Id": "a.service",
        "ActiveState": "failed",
        "UnitFileState": "static",
        "Type": "simple",
        "TriggeredBy": "a.timer",
    }
    return bool(program.units_section([block])["a.service"]["active"] == "failed")


def probe_a_record_is_not_replaced_unless_asked(program: ModuleType) -> bool:
    with sandbox(program) as (config, _root):
        record = program.Record(COMMIT, ("/etc/a/b",), blank(program))
        program.write_record(config, record)
        try:
            program.write_record(config, record)
        except program.Failure:
            return True
        return False


def probe_a_pinned_record_survives_pruning(program: ModuleType) -> bool:
    with sandbox(program, keep=1) as (config, _root):
        program.write_record(config, program.Record(COMMIT, ("/etc/a/b",), blank(program)))
        program.pin_record(config, COMMIT)
        program.write_record(config, program.Record(OTHER, ("/etc/a/b",), blank(program)))
        return bool(program.list_commits(config) == [OTHER, COMMIT])


def probe_old_records_are_pruned(program: ModuleType) -> bool:
    with sandbox(program, keep=2) as (config, _root):
        for number in range(5):
            record = program.Record(f"{number:040x}", ("/etc/a/b",), blank(program))
            program.write_record(config, record)
        return bool(program.list_commits(config) == [f"{4:040x}", f"{3:040x}"])


def probe_the_order_is_the_sequence_not_the_name(program: ModuleType) -> bool:
    with sandbox(program, keep=2) as (config, _root):
        for commit in ("9" * 40, "5" * 40, "1" * 40):
            program.write_record(config, program.Record(commit, ("/etc/a/b",), blank(program)))
        return bool(program.list_commits(config) == ["1" * 40, "5" * 40])


def probe_a_record_with_no_declaration_is_refused(program: ModuleType) -> bool:
    with sandbox(program) as (config, _root):
        try:
            program.command_record(config, COMMIT, factory(blank(program)))
        except program.Failure:
            return True
        return False


def probe_a_no_files_record_is_never_clean(program: ModuleType) -> bool:
    with sandbox(program) as (config, _root):
        program.command_record(config, COMMIT, factory(blank(program)), no_files=True)
        out = io.StringIO()
        code = program.command_compare(config, COMMIT, factory(blank(program)), out)
        return bool(
            code == 2 and "clean" not in out.getvalue() and "not compared" in out.getvalue()
        )


def probe_compare_uses_the_directories_the_record_names(program: ModuleType) -> bool:
    with sandbox(program) as (config, root):
        first, second = root / "first", root / "second"
        first.mkdir()
        second.mkdir()
        declaration = Path(config.declaration_dir) / "a.dirs"
        declaration.write_text(f"{first}\n", encoding="utf-8")
        program.command_record(config, COMMIT, factory(blank(program)))
        declaration.write_text(f"{second}\n", encoding="utf-8")
        seen: list[Sequence[str]] = []

        def watching(dirs: Sequence[str]) -> dict[str, Collector]:
            seen.append(dirs)
            return factory(blank(program))(dirs)

        program.command_compare(config, COMMIT, watching, io.StringIO())
        return [list(dirs) for dirs in seen] == [[str(first)]]


# What each control is, the changes that break it, and the probe that must notice.
CONTROLS: tuple[tuple[str, tuple[tuple[str, str], ...], Callable[[ModuleType], bool]], ...] = (
    (
        "no link is followed while opening a path",
        (("os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC", "os.O_DIRECTORY | os.O_CLOEXEC"),),
        probe_links_in_a_parent_path_are_refused,
    ),
    (
        "a linked directory is recorded as a link and not entered",
        (
            ("info = entry.stat(follow_symlinks=False)", "info = entry.stat(follow_symlinks=True)"),
            (
                "            descriptor = os.open(name, _DIR_FLAGS, dir_fd=parent)\n"
                "        except FileNotFoundError:\n            return\n",
                "            descriptor = os.open(\n"
                "                name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=parent\n"
                "            )\n        except FileNotFoundError:\n            return\n",
            ),
        ),
        probe_a_linked_directory_is_listed_and_never_entered,
    ),
    (
        "any difference makes the exit status one",
        (("return 1 if lines else 0", "return 0"),),
        probe_a_difference_exits_one,
    ),
    (
        "a collector that crashes is a failure",
        (
            (
                '            message = f"{name}: collector crashed ({type(error).__name__})"\n'
                "            raise Failure(message) from error\n",
                "            sections[name] = {}\n            continue\n",
            ),
        ),
        probe_a_crashing_collector_is_a_failure,
    ),
    (
        "any other crash of the program is exit two",
        (
            (
                'err.write(f"host-record: failed ({type(error).__name__})\\n")\n        return 2',
                'err.write(f"host-record: failed ({type(error).__name__})\\n")\n        return 0',
            ),
        ),
        probe_a_crash_of_the_program_is_exit_two,
    ),
    (
        "a record is written with mode 0600",
        (("os.fchmod(handle.fileno(), 0o600)", "os.fchmod(handle.fileno(), 0o644)"),),
        probe_a_record_is_written_root_only,
    ),
    (
        "a record that others can read is refused",
        (
            (
                "or info.st_uid != owner_uid or info.st_mode & 0o077:",
                "or info.st_uid != owner_uid:",
            ),
        ),
        probe_a_record_others_can_read_is_refused,
    ),
    (
        "ephemeral ports are left out",
        (("port < EPHEMERAL_PORT", "port < 70000"),),
        probe_ephemeral_ports_are_left_out,
    ),
    (
        "only a port a system service owns is recorded",
        (
            (
                "if any(owner_is_system_service(group) for group in owners.get(listener.inode",
                "if True or any(group for group in owners.get(listener.inode",
            ),
        ),
        probe_a_port_only_a_system_service_owns_is_recorded,
    ),
    (
        "a login's own service is not a system service",
        (('    if "user.slice" in parts:\n        return False\n', ""),),
        probe_a_login_s_user_service_is_not_a_system_service,
    ),
    (
        "an added name is reported",
        (('lines.append(f"added {_noun(name, new[key])} {shown}")', "pass"),),
        probe_an_added_name_is_reported,
    ),
    (
        "a missing name is reported",
        (('lines.append(f"missing {_noun(name, old[key])} {shown}")', "pass"),),
        probe_a_missing_name_is_reported,
    ),
    (
        "a changed file's hash is never printed",
        (
            (
                'return f"changed {noun} {shown} content"',
                'return f"changed {noun} {shown} content {now}"',
            ),
        ),
        probe_a_hash_is_never_printed,
    ),
    (
        "an upgraded package is named as an upgrade",
        (('word = "upgraded" if order < 0 else "downgraded"', 'word = "changed"'),),
        probe_an_upgraded_package_has_its_own_word,
    ),
    (
        "the file opened is the file that was listed",
        (("not stat.S_ISREG(info.st_mode) or not _same_file(info, expected)", "False"),),
        probe_a_file_that_is_not_the_listed_one_is_refused,
    ),
    (
        "the directory opened is the directory that was listed",
        (("if not _same_file(os.fstat(descriptor), info):", "if False:"),),
        probe_a_directory_that_is_not_the_listed_one_is_refused,
    ),
    (
        "a forbidden root below a walked directory is skipped",
        (
            (
                'if any(child == root or child.startswith(root + "/") for root in self.forbidden):',
                "if False:",
            ),
        ),
        probe_a_forbidden_root_below_a_walked_directory_is_skipped,
    ),
    (
        "a parent of a forbidden root cannot be declared",
        (('or root.startswith(path + "/")', ""),),
        probe_a_parent_of_a_forbidden_root_is_refused,
    ),
    (
        "the entry limit is checked before a directory is sorted",
        (("if self.count + len(found) > MAX_ENTRIES:", "if False:"),),
        probe_the_entry_limit_comes_before_the_sort,
    ),
    (
        "a file over the size bound is refused",
        (("if info.st_size > MAX_FILE_BYTES:", "if False:"),),
        probe_a_file_over_the_size_bound_is_refused_by_name,
    ),
    (
        "a file that takes too long to read is refused",
        (("if _clock() > deadline:", "if False:"),),
        probe_a_file_that_takes_too_long_is_refused_by_name,
    ),
    (
        "a host that never settles is a failure",
        (
            (
                "        if not busy:\n            return result\n",
                "        if True:\n            return result\n",
            ),
        ),
        probe_a_host_that_never_settles_is_a_failure,
    ),
    (
        "a unit in transition is busy",
        (('block.get("ActiveState") in TRANSITIONAL_STATES', 'block.get("ActiveState") in ()'),),
        probe_a_unit_in_transition_is_busy,
    ),
    (
        "a service a timer, socket or path unit starts is idle",
        (('or bool(block.get("TriggeredBy", "").strip())', "or False"),),
        probe_a_service_a_trigger_starts_is_idle,
    ),
    (
        "a service a bus name starts is idle",
        (('or bool(block.get("BusName", "").strip())', "or False"),),
        probe_a_service_a_bus_name_starts_is_idle,
    ),
    (
        "an on-demand service that failed is still failed",
        (
            (
                'if _on_demand(block, timers) and active != "failed":',
                "if _on_demand(block, timers):",
            ),
        ),
        probe_an_on_demand_service_that_failed_is_still_failed,
    ),
    (
        "a record of a commit is not replaced unless asked",
        (
            (
                "            if not replace:\n                fail(",
                "            if False:\n                fail(",
            ),
        ),
        probe_a_record_is_not_replaced_unless_asked,
    ),
    (
        "a pinned record is never pruned",
        (
            (
                "ranked = _newest_first([c for c in present if c not in index.pins], numbered)",
                "ranked = _newest_first(list(present), numbered)",
            ),
        ),
        probe_a_pinned_record_survives_pruning,
    ),
    (
        "records beyond the last few are pruned",
        (("dropped = ranked[max(config.keep, 1) :]", "dropped = []"),),
        probe_old_records_are_pruned,
    ),
    (
        "the order of records is their sequence, never their name or age",
        (("key=lambda c: (index.records.get(c, 0), c)", "key=lambda c: c"),),
        probe_the_order_is_the_sequence_not_the_name,
    ),
    (
        "a record that covers no file is refused",
        (("        if not directories:\n", "        if False:\n"),),
        probe_a_record_with_no_declaration_is_refused,
    ),
    (
        "a record made with no files is never clean",
        (("if not record.files_compared:", "if False:"),),
        probe_a_no_files_record_is_never_clean,
    ),
    (
        "compare looks only in the directories the record names",
        (
            (
                "now = collect_sections(factory(record.declared_dirs))",
                "now = collect_sections(factory(read_declarations(config)))",
            ),
        ),
        probe_compare_uses_the_directories_the_record_names,
    ),
)


class EachControlIsTested(unittest.TestCase):
    def test_every_probe_passes_on_the_real_program(self) -> None:
        for name, _edits, probe in CONTROLS:
            with self.subTest(control=name):
                self.assertTrue(probe(hr), f"the probe for '{name}' fails on the real program")

    def test_every_probe_goes_red_when_its_control_is_broken(self) -> None:
        for name, edits, probe in CONTROLS:
            with self.subTest(control=name):
                self.assertFalse(
                    probe(mutant(*edits)),
                    f"breaking '{name}' left its probe green: the control is not tested",
                )

    def test_a_mutant_that_changes_nothing_is_not_mistaken_for_a_break(self) -> None:
        self.assertTrue(
            probe_a_difference_exits_one(
                mutant(("return 1 if lines else 0", "return 1 if lines else 0"))
            )
        )

    def test_a_text_that_is_not_in_the_program_exactly_once_is_refused(self) -> None:
        for text in ("this text is nowhere in the program", "fail("):
            with self.subTest(text=text), self.assertRaises(AssertionError):
                mutant((text, "pass"))


if __name__ == "__main__":
    unittest.main()
