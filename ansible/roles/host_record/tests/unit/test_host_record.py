"""Unit tests for the host record program: parsers, canonical text, comparison, walk, store.

They need no host: text readers run on fixtures, the walk and the store on temporary directories.
"""

import io
import json
import os
import socket
import stat
import tempfile
import unittest
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import cast
from unittest import mock

import host_record as hr

OWNER = os.geteuid()
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
HASH_ONE = "1" * 64
HASH_TWO = "2" * 64


def empty_sections() -> hr.Sections:
    return {name: {} for name in hr.SECTION_ORDER}


def baseline() -> hr.Sections:
    sections = empty_sections()
    sections["units"] = {
        "ssh.service": {"active": "active", "enabled": "enabled"},
        "backup.timer": {"active": "active", "enabled": "enabled"},
    }
    sections["ports"] = {"tcp 0.0.0.0:22": {}}
    sections["packages"] = {
        "bar:amd64": {"version": "1.0"},
        "foo:amd64": {"version": "2.0"},
    }
    sections["users"] = {"root": {"gid": "0", "home": "/root", "shell": "/bin/bash", "uid": "0"}}
    sections["groups"] = {"root": {"gid": "0", "members": ""}}
    sections["compose_projects"] = {"web": {}}
    sections["compose_services"] = {
        "web/app": {"image_ids": "sha256:aaa", "refs": "img@sha256:aaa", "states": "running"}
    }
    sections["files"] = {
        "/etc/x": {
            "group": "root",
            "mode": "0644",
            "owner": "root",
            "sha256": HASH_ONE,
            "type": "file",
        },
        "/etc/d": {"group": "root", "mode": "0755", "owner": "root", "type": "dir"},
    }
    return sections


def copy_of(sections: hr.Sections) -> hr.Sections:
    return {
        name: {key: dict(attrs) for key, attrs in section.items()}
        for name, section in sections.items()
    }


def answer(sections: hr.Sections, name: str) -> hr.Collector:
    def collect() -> hr.Section:
        return copy_of(sections)[name]

    return collect


def wrong(value: object) -> hr.Collector:
    """A collector that answers with something that is not a section."""
    return cast(hr.Collector, lambda: value)


def drop_sections(document: dict[str, object]) -> None:
    del document["sections"]


def non_string_attribute(document: dict[str, object]) -> None:
    sections = document["sections"]
    assert isinstance(sections, dict)  # noqa: S101 (a test narrows a type)
    sections["units"] = {"u": {"active": 1}}


def fixed(sections: hr.Sections) -> Callable[[Sequence[str]], Mapping[str, hr.Collector]]:
    """A collector factory that answers with the given sections and never touches the host."""

    def factory(_directories: Sequence[str]) -> Mapping[str, hr.Collector]:
        return {name: answer(sections, name) for name in hr.SECTION_ORDER}

    return factory


def crashing(
    sections: hr.Sections, name: str, error: Exception
) -> Callable[[Sequence[str]], Mapping[str, hr.Collector]]:
    def crash() -> hr.Section:
        raise error

    def factory(directories: Sequence[str]) -> Mapping[str, hr.Collector]:
        collectors = dict(fixed(sections)(directories))
        collectors[name] = crash
        return collectors

    return factory


class Sandbox(unittest.TestCase):
    """A temporary state directory and declaration directory owned by the test's own user."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.state = self.root / "state"
        self.declarations = self.root / "declared"
        self.declarations.mkdir(mode=0o755)
        self.declarations.chmod(0o755)
        self.config = hr.Config(
            state_dir=str(self.state),
            declaration_dir=str(self.declarations),
            passwd=str(self.root / "passwd"),
            group=str(self.root / "group"),
            proc_net=str(self.root / "net"),
            docker=str(self.root / "no-docker"),
            owner_uid=OWNER,
        )

    def declare(self, name: str, *lines: str, mode: int = 0o644) -> Path:
        path = self.declarations / name
        path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        path.chmod(mode)
        return path

    def record(self, commit: str, sections: hr.Sections | None = None) -> None:
        hr.write_record(self.config, hr.Record(commit, (), sections or baseline()))


def block(
    name: str,
    *,
    active: str = "active",
    enabled: str = "enabled",
    kind: str = "simple",
    remain: str = "no",
    transient: str = "no",
    load: str = "loaded",
) -> str:
    return (
        f"Id={name}\nLoadState={load}\nActiveState={active}\nUnitFileState={enabled}\n"
        f"Type={kind}\nRemainAfterExit={remain}\nTransient={transient}\n"
    )


class UnitParsing(unittest.TestCase):
    def test_names_come_from_both_listings_once_and_templates_are_left_out(self) -> None:
        files = (
            "ssh.service enabled enabled\ngetty@.service enabled enabled\nbackup.timer enabled -\n"
        )
        loaded = (
            "ssh.service loaded active running OpenSSH\nrun-x.service loaded active running x\n"
        )
        self.assertEqual(
            hr.parse_unit_names(files, loaded), ["backup.timer", "run-x.service", "ssh.service"]
        )

    def test_blocks_are_split_on_blank_lines(self) -> None:
        text = block("a.service") + "\n" + block("b.service")
        self.assertEqual(
            [b["Id"] for b in hr.parse_property_blocks(text)], ["a.service", "b.service"]
        )

    def test_volatile_units_are_left_out_by_rule(self) -> None:
        blocks = hr.parse_property_blocks(
            "\n".join(
                [
                    block("ssh.service"),
                    block("run-r1234.service", transient="yes"),
                    block("ghost.service", load="not-found"),
                    block("user@1000.service"),
                    block("user-runtime-dir@0.service"),
                ]
            )
        )
        self.assertEqual(list(hr.units_section(blocks)), ["ssh.service"])

    def test_a_service_that_runs_and_stops_is_idle_unless_it_failed(self) -> None:
        blocks = hr.parse_property_blocks(
            "\n".join(
                [
                    block("job.service", kind="oneshot", active="activating"),
                    block("bad.service", kind="oneshot", active="failed"),
                    block("kept.service", kind="oneshot", remain="yes", active="active"),
                    block("backup.service", active="inactive"),
                    block("backup.timer", active="active"),
                    block("daemon.service", active="inactive"),
                ]
            )
        )
        section = hr.units_section(blocks)
        self.assertEqual(section["job.service"]["active"], "idle")
        self.assertEqual(section["bad.service"]["active"], "failed")
        self.assertEqual(section["kept.service"]["active"], "active")
        self.assertEqual(section["backup.service"]["active"], "idle")
        self.assertEqual(section["daemon.service"]["active"], "inactive")

    def test_a_masked_unit_keeps_its_enabled_state_and_none_stands_for_no_file(self) -> None:
        blocks = hr.parse_property_blocks(
            block("m.service", enabled="masked", active="inactive")
            + "\n"
            + block("n.service", enabled="")
        )
        section = hr.units_section(blocks)
        self.assertEqual(section["m.service"], {"active": "inactive", "enabled": "masked"})
        self.assertEqual(section["n.service"]["enabled"], "none")

    def test_a_block_with_no_id_is_a_failure(self) -> None:
        with self.assertRaises(hr.Failure):
            hr.units_section([{"ActiveState": "active"}])


class OtherParsing(unittest.TestCase):
    def test_only_installed_packages_are_kept_and_the_architecture_is_in_the_name(self) -> None:
        text = "bar\tamd64\t1.0\tii \nold\tamd64\t0.1\trc \nlibx\tall\t3\tii \n"
        self.assertEqual(
            hr.packages_section(text),
            {"bar:amd64": {"version": "1.0"}, "libx:all": {"version": "3"}},
        )

    def test_a_package_line_of_the_wrong_shape_is_a_failure(self) -> None:
        with self.assertRaises(hr.Failure):
            hr.packages_section("bar amd64 1.0 ii\n")

    def test_listening_sockets_only_and_ephemeral_ports_left_out(self) -> None:
        header = "  sl  local_address rem_address   st\n"
        tcp = (
            header
            + "   0: 00000000:0016 00000000:0000 0A 0:0 00:0 0 0 0\n"
            + "   1: 0100007F:1F90 00000000:0000 0A 0:0 00:0 0 0 0\n"
            + "   2: 0100007F:B000 00000000:0000 0A 0:0 00:0 0 0 0\n"
            + "   3: 0100007F:0050 0100007F:9999 01 0:0 00:0 0 0 0\n"
        )
        self.assertEqual(
            sorted(hr.ports_section("tcp", tcp)), ["tcp 0.0.0.0:22", "tcp 127.0.0.1:8080"]
        )

    def test_ipv6_and_udp_tables_are_read(self) -> None:
        header = "  sl  local_address rem_address   st\n"
        tcp6 = header + "   0: 00000000000000000000000001000000:0016 0:0 0A 0:0 00:0 0 0 0\n"
        udp = header + "   0: 00000000:0044 00000000:0000 07 0:0 00:0 0 0 0\n"
        self.assertEqual(list(hr.ports_section("tcp6", tcp6)), ["tcp6 [::1]:22"])
        self.assertEqual(list(hr.ports_section("udp", udp)), ["udp 0.0.0.0:68"])

    def test_an_unreadable_row_is_a_failure(self) -> None:
        with self.assertRaises(hr.Failure):
            hr.ports_section("tcp", "header\n  0: zz:zz 0:0 0A\n")

    def test_accounts_keep_no_password_field_and_groups_sort_their_members(self) -> None:
        users = hr.users_section(
            "root:x:0:0:root:/root:/bin/bash\n# c\n\napp:x:1000:1000:A:/home/app:/bin/sh\n"
        )
        self.assertEqual(
            users["app"], {"gid": "1000", "home": "/home/app", "shell": "/bin/sh", "uid": "1000"}
        )
        groups = hr.groups_section("adm:x:4:zed,amy\nroot:x:0:\n")
        self.assertEqual(groups["adm"], {"gid": "4", "members": "amy,zed"})
        self.assertEqual(groups["root"]["members"], "")

    def test_a_malformed_account_line_is_a_failure(self) -> None:
        with self.assertRaises(hr.Failure):
            hr.users_section("root:x:0:0\n")
        with self.assertRaises(hr.Failure):
            hr.groups_section("root:x:0\n")

    def test_containers_keep_image_digests_and_never_ids_and_skip_one_off_runs(self) -> None:
        def line(service: str, image_id: str, state: str, oneoff: str = "False") -> str:
            labels = {
                "com.docker.compose.project": "web",
                "com.docker.compose.service": service,
                "com.docker.compose.oneoff": oneoff,
            }
            return json.dumps(
                {"labels": labels, "image": f"img@{image_id}", "image_id": image_id, "state": state}
            )

        text = "\n".join(
            [
                line("app", "sha256:aaa", "running"),
                line("app", "sha256:aaa", "restarting"),
                line("db", "sha256:bbb", "running"),
                line("tool", "sha256:ccc", "exited", oneoff="True"),
            ]
        )
        projects, services = hr.containers_sections(text)
        self.assertEqual(projects, {"web": {}})
        self.assertEqual(sorted(services), ["web/app", "web/db"])
        self.assertEqual(services["web/app"]["states"], "restarting,running")
        self.assertEqual(services["web/app"]["image_ids"], "sha256:aaa")

    def test_a_container_line_of_the_wrong_shape_is_a_failure(self) -> None:
        for text in (
            "not json",
            "[]",
            '{"labels": {}}',
            '{"labels":{},"image":"i","image_id":"d","state":"s"}',
        ):
            with self.subTest(text=text), self.assertRaises(hr.Failure):
                hr.containers_sections(text)


class CanonicalText(unittest.TestCase):
    def test_the_same_record_built_in_another_order_is_the_same_bytes(self) -> None:
        one = baseline()
        two: hr.Sections = {
            name: dict(reversed(list(one[name].items()))) for name in reversed(hr.SECTION_ORDER)
        }
        text_one = hr.canonical(hr.Record(COMMIT_A, ("/etc/b", "/etc/a"), one))
        text_two = hr.canonical(hr.Record(COMMIT_A, ("/etc/a", "/etc/b"), two))
        self.assertEqual(text_one, text_two)
        self.assertTrue(text_one.endswith("\n"))
        self.assertTrue(text_one.isascii())

    def test_a_record_reads_back_as_it_was_written(self) -> None:
        record = hr.Record(COMMIT_A, ("/etc/a/b",), baseline())
        self.assertEqual(hr.parse_record(hr.canonical(record), COMMIT_A), record)

    def test_a_record_that_is_not_exactly_the_written_shape_is_refused(self) -> None:
        good = json.loads(hr.canonical(hr.Record(COMMIT_A, (), baseline())))
        broken: list[Callable[[dict[str, object]], None]] = [
            lambda d: d.update(schema=2),
            lambda d: d.update(commit=COMMIT_B),
            lambda d: d.update(extra=1),
            drop_sections,
            lambda d: d.update(declared_dirs=["/etc"]),
            lambda d: d.update(declared_dirs=["/proc/sys/x"]),
            lambda d: d.update(declared_dirs="/etc/a/b"),
            lambda d: d.update(sections={"units": {}}),
            non_string_attribute,
        ]
        for index, damage in enumerate(broken):
            document = json.loads(json.dumps(good))
            damage(document)
            with self.subTest(case=index), self.assertRaises(hr.Failure):
                hr.parse_record(json.dumps(document), COMMIT_A)
        with self.assertRaises(hr.Failure):
            hr.parse_record("{not json", COMMIT_A)


class Comparison(unittest.TestCase):
    def test_a_host_that_matches_its_record_has_no_difference(self) -> None:
        self.assertEqual(hr.diff_sections(baseline(), baseline()), [])

    def test_each_kind_of_difference_is_one_plain_line(self) -> None:
        now = baseline()
        now["units"]["foo.timer"] = {"active": "active", "enabled": "enabled"}
        del now["units"]["backup.timer"]
        now["units"]["ssh.service"]["active"] = "failed"
        del now["packages"]["bar:amd64"]
        now["packages"]["foo:amd64"]["version"] = "2.1"
        now["files"]["/etc/x"]["mode"] = "0600"
        now["files"]["/etc/new"] = {
            "group": "root",
            "mode": "0644",
            "owner": "root",
            "type": "symlink",
        }
        now["ports"]["tcp 0.0.0.0:9000"] = {}
        self.assertEqual(
            hr.diff_sections(baseline(), now),
            [
                "missing unit backup.timer",
                "added unit foo.timer",
                "changed unit ssh.service active active -> failed",
                "added port tcp 0.0.0.0:9000",
                "missing package bar:amd64",
                "changed package foo:amd64 version 2.0 -> 2.1",
                "added symlink /etc/new",
                "changed file /etc/x mode 0644 -> 0600",
            ],
        )

    def test_a_change_of_content_is_named_without_either_hash(self) -> None:
        now = baseline()
        now["files"]["/etc/x"]["sha256"] = HASH_TWO
        lines = hr.diff_sections(baseline(), now)
        self.assertEqual(lines, ["changed file /etc/x content"])
        self.assertNotIn(HASH_ONE, "".join(lines))
        self.assertNotIn(HASH_TWO, "".join(lines))

    def test_a_missing_directory_and_a_changed_service_image_are_named(self) -> None:
        now = baseline()
        del now["files"]["/etc/d"]
        now["compose_services"]["web/app"]["image_ids"] = "sha256:bbb"
        del now["compose_projects"]["web"]
        self.assertEqual(
            hr.diff_sections(baseline(), now),
            [
                "missing compose project web",
                "changed compose service web/app image_ids sha256:aaa -> sha256:bbb",
                "missing dir /etc/d",
            ],
        )

    def test_a_name_cannot_forge_a_second_line(self) -> None:
        now = baseline()
        now["files"]["/etc/a\nmissing package root:amd64"] = {
            "group": "g",
            "mode": "0600",
            "owner": "o",
            "type": "file",
        }
        lines = hr.diff_sections(baseline(), now)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0], "added file /etc/a\\x0amissing package root:amd64")


class Commands(Sandbox):
    def compare(
        self, factory: Callable[[Sequence[str]], Mapping[str, hr.Collector]], commit: str = COMMIT_A
    ) -> tuple[int, str]:
        out = io.StringIO()
        return hr.command_compare(self.config, commit, factory, out), out.getvalue()

    def test_record_then_compare_on_an_unchanged_host_is_clean(self) -> None:
        self.assertEqual(hr.command_record(self.config, COMMIT_A, fixed(baseline())), 0)
        self.assertEqual(self.compare(fixed(baseline())), (0, "clean\n"))

    def test_an_added_unit_is_named_and_the_exit_is_one(self) -> None:
        for unit in ("foo.timer", "other.service", "x.socket"):
            with self.subTest(unit=unit):
                hr.command_record(self.config, COMMIT_A, fixed(baseline()))
                now = baseline()
                now["units"][unit] = {"active": "active", "enabled": "enabled"}
                self.assertEqual(self.compare(fixed(now)), (1, f"added unit {unit}\n"))

    def test_a_changed_file_is_named_and_the_exit_is_one(self) -> None:
        for path, mode in (("/etc/x", "0600"), ("/etc/x", "0666"), ("/etc/d", "0700")):
            with self.subTest(path=path, mode=mode):
                hr.command_record(self.config, COMMIT_A, fixed(baseline()))
                now = baseline()
                was = now["files"][path]["mode"]
                now["files"][path]["mode"] = mode
                noun = now["files"][path]["type"]
                self.assertEqual(
                    self.compare(fixed(now)), (1, f"changed {noun} {path} mode {was} -> {mode}\n")
                )

    def test_a_missing_package_is_named_and_the_exit_is_one(self) -> None:
        for package in ("bar:amd64", "foo:amd64"):
            with self.subTest(package=package):
                hr.command_record(self.config, COMMIT_A, fixed(baseline()))
                now = baseline()
                del now["packages"][package]
                self.assertEqual(self.compare(fixed(now)), (1, f"missing package {package}\n"))

    def test_a_collector_that_crashes_is_a_failure_and_never_clean(self) -> None:
        hr.command_record(self.config, COMMIT_A, fixed(baseline()))
        for name in hr.SECTION_ORDER:
            for error in (RuntimeError("boom"), KeyError("k"), OSError("denied")):
                with self.subTest(section=name, error=type(error).__name__):
                    out = io.StringIO()
                    err = io.StringIO()
                    code = self._compare_main(crashing(baseline(), name, error), out, err)
                    self.assertEqual(code, 2)
                    self.assertNotIn("clean", out.getvalue())
                    self.assertIn(name, err.getvalue())

    def _compare_main(
        self,
        factory: Callable[[Sequence[str]], Mapping[str, hr.Collector]],
        out: io.StringIO,
        err: io.StringIO,
    ) -> int:
        with mock.patch.object(hr, "production_collectors", lambda _c, _r, dirs: factory(dirs)):
            return hr.main(["compare", COMMIT_A], config=self.config, out=out, err=err)

    def test_a_collector_with_an_answer_of_the_wrong_shape_is_a_failure(self) -> None:
        hr.command_record(self.config, COMMIT_A, fixed(baseline()))
        wrong_answers: list[object] = [{"k": "not-a-mapping"}, {"k": {"a": 1}}, [], None]
        for bad in wrong_answers:
            with self.subTest(bad=bad):
                collectors = dict(fixed(baseline())([]))
                collectors["packages"] = wrong(bad)
                with self.assertRaises(hr.Failure):
                    hr.collect_sections(collectors)

    def test_collectors_that_are_not_exactly_the_sections_are_refused(self) -> None:
        collectors = dict(fixed(baseline())([]))
        del collectors["ports"]
        with self.assertRaises(hr.Failure):
            hr.collect_sections(collectors)

    def test_a_crashing_collector_leaves_no_record_behind(self) -> None:
        with self.assertRaises(hr.Failure):
            hr.command_record(
                self.config, COMMIT_A, crashing(baseline(), "units", RuntimeError("x"))
            )
        self.assertFalse(self.state.exists() and any(self.state.iterdir()))

    def test_compare_of_a_commit_with_no_record_is_a_failure(self) -> None:
        self.record(COMMIT_A)
        with self.assertRaises(hr.Failure):
            self.compare(fixed(baseline()), COMMIT_B)

    def test_compare_looks_only_in_the_directories_the_record_names(self) -> None:
        self.declare("one.dirs", "/etc/first")
        directories = hr.read_declarations(self.config)
        hr.command_record(self.config, COMMIT_A, fixed(baseline()))
        seen: list[Sequence[str]] = []

        def factory(dirs: Sequence[str]) -> Mapping[str, hr.Collector]:
            seen.append(dirs)
            return fixed(baseline())(dirs)

        self.declare("two.dirs", "/etc/second")
        self.assertEqual(self.compare(factory)[0], 0)
        self.assertEqual(directories, ["/etc/first"])
        self.assertEqual(list(seen[0]), ["/etc/first"])


class Declarations(Sandbox):
    def test_directories_come_from_every_dirs_file_sorted_once_each(self) -> None:
        self.declare("b.dirs", "# a comment", "", "/usr/local/sbin")
        self.declare("a.dirs", "/etc/sudoers.d", "/usr/local/sbin")
        self.declare("ignored.txt", "/etc/never")
        self.assertEqual(hr.read_declarations(self.config), ["/etc/sudoers.d", "/usr/local/sbin"])

    def test_no_declaration_directory_means_no_directories(self) -> None:
        self.declarations.rmdir()
        self.assertEqual(hr.read_declarations(self.config), [])

    def test_a_path_that_may_not_be_declared_is_refused_whatever_its_spelling(self) -> None:
        for path in (
            "/etc",
            "/",
            "etc/foo",
            "/etc/../root/x",
            "/etc/./x",
            "/etc//x",
            "/etc/x/",
            "/proc/1/x",
            "/sys/class",
            "/run/x",
            "/tmp/a",  # noqa: S108 (a path that is refused)
            "/var/tmp/a",  # noqa: S108 (a path that is refused)
            "/var/lib/docker/volumes",
            "/var/lib/host-record",
            "/var/lib/host-record/sub",
            "/etc/with space",
            "/etc/new\\nline",
        ):
            with self.subTest(path=path):
                self.assertFalse(hr.valid_directory(path))
                self.declare("x.dirs", path)
                with self.assertRaises(hr.Failure):
                    hr.read_declarations(self.config)

    def test_a_path_that_may_be_declared_is_accepted(self) -> None:
        for path in (
            "/etc/sudoers.d",
            "/usr/local/sbin",
            "/var/lib/branchleft/x-y.z",
            "/opt/a_b/c@d",
        ):
            with self.subTest(path=path):
                self.assertTrue(hr.valid_directory(path))
        self.assertTrue(hr.valid_directory("/var/lib/host-recorder"))

    def test_a_file_that_others_can_write_is_refused(self) -> None:
        for mode in (0o664, 0o646, 0o666):
            with self.subTest(mode=oct(mode)):
                self.declare("w.dirs", "/etc/sudoers.d", mode=mode)
                with self.assertRaises(hr.Failure):
                    hr.read_declarations(self.config)

    def test_a_file_of_another_owner_is_refused(self) -> None:
        self.declare("x.dirs", "/etc/sudoers.d")
        other = hr.Config(
            state_dir=self.config.state_dir,
            declaration_dir=self.config.declaration_dir,
            owner_uid=OWNER + 1,
        )
        with self.assertRaises(hr.Failure):
            hr.read_declarations(other)

    def test_a_link_in_place_of_a_declaration_is_refused(self) -> None:
        real = self.root / "real.txt"
        real.write_text("/etc/sudoers.d\n", encoding="utf-8")
        (self.declarations / "link.dirs").symlink_to(real)
        with self.assertRaises(hr.Failure):
            hr.read_declarations(self.config)

    def test_a_declaration_directory_others_can_write_is_refused(self) -> None:
        self.declare("x.dirs", "/etc/sudoers.d")
        self.declarations.chmod(0o777)
        with self.assertRaises(hr.Failure):
            hr.read_declarations(self.config)

    def test_a_declaration_directory_reached_through_a_link_is_refused(self) -> None:
        link = self.root / "link"
        link.symlink_to(self.declarations)
        config = hr.Config(declaration_dir=str(link / "x"), owner_uid=OWNER)
        with self.assertRaises(hr.Failure):
            hr.read_declarations(config)


class Walk(Sandbox):
    def setUp(self) -> None:
        super().setUp()
        self.managed = self.root / "managed"
        self.managed.mkdir()
        self.outside = self.root / "outside"
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text("TOPSECRET-VALUE\n", encoding="utf-8")

    def walk(self, *directories: Path) -> hr.Section:
        return hr.collect_files([str(d) for d in directories])

    def test_every_entry_has_its_type_mode_owner_and_a_hash_of_a_file(self) -> None:
        sub = self.managed / "sub"
        sub.mkdir()
        sub.chmod(0o750)
        target = sub / "conf"
        target.write_text("hello\n", encoding="utf-8")
        target.chmod(0o640)
        section = self.walk(self.managed)
        self.assertEqual(sorted(section), [str(self.managed), str(sub), str(target)])
        entry = section[str(target)]
        self.assertEqual(entry["type"], "file")
        self.assertEqual(entry["mode"], "0640")
        self.assertEqual(
            entry["sha256"], "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
        )
        self.assertEqual(section[str(sub)]["mode"], "0750")
        self.assertNotIn("sha256", section[str(sub)])
        self.assertEqual(entry["owner"], section[str(sub)]["owner"])

    def test_no_file_content_is_ever_stored(self) -> None:
        (self.managed / "pw").write_text("hunter2-PASSWORD-VALUE\n", encoding="utf-8")
        text = hr.canonical(
            hr.Record(
                COMMIT_A,
                (str(self.managed),),
                {**empty_sections(), "files": self.walk(self.managed)},
            )
        )
        self.assertNotIn("hunter2", text)
        self.assertNotIn("PASSWORD-VALUE", text)

    def test_a_link_is_recorded_with_its_target_and_never_followed(self) -> None:
        (self.managed / "dirlink").symlink_to(self.outside)
        (self.managed / "filelink").symlink_to(self.outside / "secret.txt")
        (self.managed / "dangling").symlink_to("/nowhere/at/all")
        section = self.walk(self.managed)
        self.assertEqual(
            sorted(section),
            [
                str(self.managed),
                str(self.managed / "dangling"),
                str(self.managed / "dirlink"),
                str(self.managed / "filelink"),
            ],
        )
        self.assertEqual(section[str(self.managed / "dirlink")]["type"], "symlink")
        self.assertEqual(section[str(self.managed / "dirlink")]["target"], str(self.outside))
        self.assertNotIn("sha256", section[str(self.managed / "filelink")])
        text = hr.canonical(hr.Record(COMMIT_A, (), {**empty_sections(), "files": section}))
        self.assertNotIn("TOPSECRET", text)
        self.assertNotIn("secret.txt/", text)

    def test_a_link_swapped_in_for_a_directory_is_not_entered(self) -> None:
        (self.managed / "sub").symlink_to(self.outside)
        section = self.walk(self.managed)
        self.assertFalse(any("secret.txt" in key for key in section))

    def test_a_declared_directory_that_is_itself_a_link_is_recorded_as_a_link(self) -> None:
        link = self.root / "declared-link"
        link.symlink_to(self.outside)
        section = self.walk(link)
        self.assertEqual(list(section), [str(link)])
        self.assertEqual(section[str(link)]["type"], "symlink")

    def test_a_link_among_the_parents_of_a_declared_directory_is_a_failure(self) -> None:
        link = self.root / "parent-link"
        link.symlink_to(self.outside)
        with self.assertRaises(hr.Failure):
            self.walk(link / "anything")

    def test_a_declared_directory_that_does_not_exist_gives_nothing(self) -> None:
        self.assertEqual(self.walk(self.root / "absent"), {})
        self.assertEqual(self.walk(self.root / "absent" / "deeper"), {})

    def test_a_pipe_is_listed_as_other_and_never_opened(self) -> None:
        os.mkfifo(self.managed / "pipe")
        section = self.walk(self.managed)
        self.assertEqual(section[str(self.managed / "pipe")]["type"], "other")
        self.assertNotIn("sha256", section[str(self.managed / "pipe")])

    def test_a_socket_is_listed_as_other(self) -> None:
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.bind(str(self.managed / "s"))
        self.assertEqual(self.walk(self.managed)[str(self.managed / "s")]["type"], "other")

    def test_leftover_names_are_left_out_by_rule(self) -> None:
        for name in ("a.pyc", "b.swp", "c~", "d.tmp", ".#e", "keep.conf"):
            (self.managed / name).write_text("x", encoding="utf-8")
        (self.managed / "__pycache__").mkdir()
        (self.managed / "__pycache__" / "x.py").write_text("x", encoding="utf-8")
        self.assertEqual(
            sorted(Path(key).name for key in self.walk(self.managed)), ["keep.conf", "managed"]
        )

    def test_a_directory_on_another_filesystem_is_listed_and_not_entered(self) -> None:
        sub = self.managed / "mount"
        sub.mkdir()
        (sub / "inside").write_text("x", encoding="utf-8")
        real = os.stat(sub)

        def device(info: os.stat_result) -> int:
            return -1 if info.st_ino == real.st_ino else info.st_dev

        with mock.patch.object(hr, "_device", device):
            section = self.walk(self.managed)
        self.assertIn(str(sub), section)
        self.assertNotIn(str(sub / "inside"), section)

    def test_too_many_entries_and_too_deep_a_tree_are_failures_not_a_short_record(self) -> None:
        for number in range(5):
            (self.managed / f"f{number}").write_text("x", encoding="utf-8")
        with mock.patch.object(hr, "MAX_ENTRIES", 3), self.assertRaises(hr.Failure):
            self.walk(self.managed)
        deep = self.managed
        for _ in range(4):
            deep = deep / "d"
            deep.mkdir()
        with mock.patch.object(hr, "MAX_DEPTH", 2), self.assertRaises(hr.Failure):
            self.walk(self.managed)

    def test_the_same_tree_always_gives_the_same_record(self) -> None:
        for name in ("z", "a", "m"):
            (self.managed / name).write_text(name, encoding="utf-8")
        texts = {
            hr.canonical(
                hr.Record(COMMIT_A, (), {**empty_sections(), "files": self.walk(self.managed)})
            )
            for _ in range(3)
        }
        self.assertEqual(len(texts), 1)

    def test_a_changed_file_is_found_by_its_hash_and_mode_alone(self) -> None:
        path = self.managed / "conf"
        path.write_text("one\n", encoding="utf-8")
        path.chmod(0o644)
        before = self.walk(self.managed)
        path.write_text("two\n", encoding="utf-8")
        self.assertEqual(
            hr.diff_sections(
                {**empty_sections(), "files": before},
                {**empty_sections(), "files": self.walk(self.managed)},
            ),
            [f"changed file {path} content"],
        )
        path.chmod(0o600)
        self.assertIn(
            f"changed file {path} mode 0644 -> 0600",
            hr.diff_sections(
                {**empty_sections(), "files": before},
                {**empty_sections(), "files": self.walk(self.managed)},
            ),
        )


class Store(Sandbox):
    def test_a_record_is_written_whole_with_mode_0600_in_a_0700_directory(self) -> None:
        self.record(COMMIT_A)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        path = self.state / f"{COMMIT_A}.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(hr.read_record(self.config, COMMIT_A).sections, baseline())
        self.assertEqual([p.name for p in self.state.iterdir()], [path.name])

    def test_the_last_keep_records_are_kept_and_older_ones_removed(self) -> None:
        config = hr.Config(**{**self.config.__dict__, "keep": 3})
        self.config = config
        commits = [f"{number:040x}" for number in range(1, 7)]
        for index, commit in enumerate(commits):
            self.record(commit)
            os.utime(self.state / f"{commit}.json", ns=(index * 10**9, index * 10**9))
        self.record(f"{7:040x}")
        self.assertEqual(hr.list_commits(config)[0], f"{7:040x}")
        self.assertEqual(len(hr.list_commits(config)), 3)
        self.assertEqual(hr.list_commits(config), [f"{7:040x}", commits[5], commits[4]])

    def test_the_record_just_written_is_never_the_one_dropped(self) -> None:
        self.config = hr.Config(**{**self.config.__dict__, "keep": 1})
        self.record(COMMIT_A)
        os.utime(self.state / f"{COMMIT_A}.json", ns=(10**18, 10**18))
        self.record(COMMIT_B)
        self.assertEqual(hr.list_commits(self.config), [COMMIT_B])

    def test_files_that_are_not_records_are_left_alone(self) -> None:
        self.record(COMMIT_A)
        (self.state / "notes.txt").write_text("x", encoding="utf-8")
        self.config = hr.Config(**{**self.config.__dict__, "keep": 1})
        self.record(COMMIT_B)
        self.assertTrue((self.state / "notes.txt").exists())

    def test_a_half_written_file_from_a_crash_is_removed_and_never_listed(self) -> None:
        self.record(COMMIT_A)
        leftover = self.state / f"{hr.TEMP_PREFIX}{COMMIT_B}"
        leftover.write_text("{half", encoding="utf-8")
        self.assertEqual(hr.list_commits(self.config), [COMMIT_A])
        self.record(COMMIT_B)
        self.assertFalse(leftover.exists())

    def test_a_crash_while_writing_leaves_the_old_record_and_no_temporary_file(self) -> None:
        self.record(COMMIT_A)
        before = (self.state / f"{COMMIT_A}.json").read_bytes()
        with (
            mock.patch.object(os, "rename", side_effect=OSError("disk")),
            self.assertRaises(OSError),
        ):
            hr.write_record(self.config, hr.Record(COMMIT_A, (), empty_sections()))
        self.assertEqual((self.state / f"{COMMIT_A}.json").read_bytes(), before)
        self.assertEqual([p.name for p in self.state.iterdir()], [f"{COMMIT_A}.json"])

    def test_writing_twice_replaces_the_record_of_that_commit(self) -> None:
        self.record(COMMIT_A)
        changed = baseline()
        changed["packages"] = {}
        self.record(COMMIT_A, changed)
        self.assertEqual(hr.read_record(self.config, COMMIT_A).sections["packages"], {})
        self.assertEqual(hr.list_commits(self.config), [COMMIT_A])

    def test_a_second_writer_is_refused_while_one_holds_the_store(self) -> None:
        self.record(COMMIT_A)
        holder = hr._open_store(self.config, create=False)  # noqa: SLF001
        self.addCleanup(os.close, holder)
        import fcntl

        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(hr.Failure):
            self.record(COMMIT_B)

    def test_a_store_that_others_can_enter_is_refused(self) -> None:
        self.record(COMMIT_A)
        for mode in (0o755, 0o710, 0o701):
            with self.subTest(mode=oct(mode)):
                self.state.chmod(mode)
                with self.assertRaises(hr.Failure):
                    hr.read_record(self.config, COMMIT_A)
                with self.assertRaises(hr.Failure):
                    self.record(COMMIT_B)
        self.state.chmod(0o700)

    def test_a_store_of_another_owner_is_refused(self) -> None:
        self.record(COMMIT_A)
        other = hr.Config(**{**self.config.__dict__, "owner_uid": OWNER + 1})
        with self.assertRaises(hr.Failure):
            hr.read_record(other, COMMIT_A)

    def test_a_store_that_is_a_link_is_refused_and_nothing_is_written_through_it(self) -> None:
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        self.state.symlink_to(elsewhere)
        with self.assertRaises(hr.Failure):
            self.record(COMMIT_A)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_record_that_others_can_read_is_refused(self) -> None:
        self.record(COMMIT_A)
        path = self.state / f"{COMMIT_A}.json"
        path.chmod(0o644)
        with self.assertRaises(hr.Failure):
            hr.read_record(self.config, COMMIT_A)

    def test_a_link_in_place_of_a_record_is_refused(self) -> None:
        self.record(COMMIT_A)
        path = self.state / f"{COMMIT_B}.json"
        path.symlink_to(self.state / f"{COMMIT_A}.json")
        with self.assertRaises(hr.Failure):
            hr.read_record(self.config, COMMIT_B)

    def test_a_record_that_does_not_parse_is_refused(self) -> None:
        self.record(COMMIT_A)
        (self.state / f"{COMMIT_A}.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(hr.Failure):
            hr.read_record(self.config, COMMIT_A)

    def test_listing_a_missing_store_is_a_failure(self) -> None:
        with self.assertRaises(hr.Failure):
            hr.list_commits(self.config)


class MainProgram(Sandbox):
    """The whole program through `main`, reading fixtures where it would read the host."""

    def setUp(self) -> None:
        super().setUp()
        (self.root / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
        (self.root / "group").write_text("root:x:0:\n", encoding="utf-8")
        net = self.root / "net"
        net.mkdir()
        header = "  sl  local_address rem_address   st\n"
        (net / "tcp").write_text(
            header + "   0: 00000000:0016 00000000:0000 0A 0:0 00:0 0 0 0\n", encoding="ascii"
        )
        for name in ("udp",):
            (net / name).write_text(header, encoding="ascii")
        self.managed = self.root / "managed"
        self.managed.mkdir()
        (self.managed / "conf").write_text("one\n", encoding="utf-8")
        self.declare("test.dirs", str(self.managed))
        self.packages = "foo\tamd64\t1.0\tii \nbar\tamd64\t2.0\tii \n"
        self.units = [block("ssh.service"), block("backup.timer")]

    def run_fake(self, argv: Sequence[str]) -> str:
        if argv[1] == "list-unit-files" or argv[1] == "list-units":
            return "ssh.service enabled\nbackup.timer enabled\n"
        if argv[1] == "show":
            return "\n".join(self.units)
        if argv[0] == hr.DPKG_QUERY:
            return self.packages
        raise AssertionError(argv)

    def main(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        code = hr.main(list(argv), config=self.config, run=self.run_fake, out=out, err=err)
        return code, out.getvalue(), err.getvalue()

    def test_record_then_a_clean_compare_then_each_kind_of_change_is_named(self) -> None:
        self.assertEqual(self.main("record", COMMIT_A), (0, "", ""))
        self.assertEqual(self.main("compare", COMMIT_A), (0, "clean\n", ""))
        self.assertEqual(self.main("list"), (0, f"{COMMIT_A}\n", ""))

        self.units.append(block("added.timer"))
        self.assertEqual(self.main("compare", COMMIT_A)[:2], (1, "added unit added.timer\n"))
        self.units.pop()

        (self.managed / "conf").write_text("two\n", encoding="utf-8")
        self.assertEqual(
            self.main("compare", COMMIT_A)[:2],
            (1, f"changed file {self.managed / 'conf'} content\n"),
        )
        (self.managed / "conf").write_text("one\n", encoding="utf-8")
        self.assertEqual(self.main("compare", COMMIT_A)[0], 0)

        self.packages = "foo\tamd64\t1.0\tii \n"
        self.assertEqual(self.main("compare", COMMIT_A)[:2], (1, "missing package bar:amd64\n"))

    def test_a_command_that_fails_is_exit_two_and_never_clean(self) -> None:
        self.assertEqual(self.main("record", COMMIT_A)[0], 0)

        def broken(argv: Sequence[str]) -> str:
            if argv[0] == hr.DPKG_QUERY:
                message = "dpkg-query exited 1"
                raise hr.Failure(message)
            return self.run_fake(argv)

        out, err = io.StringIO(), io.StringIO()
        code = hr.main(["compare", COMMIT_A], config=self.config, run=broken, out=out, err=err)
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("packages", err.getvalue())

    def test_a_record_that_cannot_be_collected_is_not_written(self) -> None:
        self.units = ["Id=\n"]
        self.assertEqual(self.main("record", COMMIT_A)[0], 2)
        self.assertEqual(self.main("list")[0], 2)

    def test_compare_of_a_commit_that_was_never_recorded_is_exit_two(self) -> None:
        self.assertEqual(self.main("record", COMMIT_A)[0], 0)
        code, out, err = self.main("compare", COMMIT_B)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no readable record", err)

    def test_a_commit_that_is_not_forty_hex_digits_is_a_usage_error_of_exit_two(self) -> None:
        for bad in ("abc", "A" * 40, "g" * 40, "a" * 41, "../" + "a" * 37, ""):
            with self.subTest(commit=bad), mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    self.main("record", bad)
                self.assertEqual(caught.exception.code, 2)

    def test_a_run_that_is_not_the_owner_is_refused(self) -> None:
        self.config = hr.Config(**{**self.config.__dict__, "owner_uid": OWNER + 1})
        code, out, err = self.main("list")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("root", err)

    def test_an_error_is_reported_by_name_and_never_with_a_value(self) -> None:
        (self.managed / "secret").write_text("S3CRET-VALUE\n", encoding="utf-8")
        with mock.patch.object(hr, "collect_sections", side_effect=ValueError("S3CRET-VALUE")):
            code, out, err = self.main("record", COMMIT_A)
        self.assertEqual((code, out), (2, ""))
        self.assertNotIn("S3CRET", err)
        self.assertIn("ValueError", err)

    def test_the_record_holds_no_file_content_only_hashes(self) -> None:
        (self.managed / "secret").write_text("S3CRET-VALUE\n", encoding="utf-8")
        self.main("record", COMMIT_A)
        self.assertNotIn(b"S3CRET", (self.state / f"{COMMIT_A}.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
