"""Unit tests for the host record program: parsers, canonical text, comparison, walk, store.

They need no host: text readers run on fixtures, the walk and the store on temporary directories.
"""

import argparse
import io
import json
import os
import shutil
import socket
import stat
import tempfile
import unittest
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import NoReturn, cast
from unittest import mock

import host_record as hr

OWNER = os.geteuid()
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
HASH_ONE = "1" * 64
HASH_TWO = "2" * 64
DECLARED = ("/etc/sudoers.d",)
# The program's forbidden roots as shipped. A sandbox under /tmp (Linux) would otherwise be refused,
# so each sandbox drops the roots that hold it, and a test of the rule itself puts them back.
SHIPPED_ROOTS = hr.FORBIDDEN_ROOTS


PORT_HEADER = "  sl  local_address rem_address   st ... inode\n"
SERVICE_GROUP = "/system.slice/ssh.service"


def socket_row(number: int, local: str, state: str, inode: int) -> str:
    """One row of a `/proc/net` table, with the columns that follow the state."""
    queues = "00000000:00000000 00:00000000 00000000"
    return f"  {number}: {local} 00000000:0000 {state} {queues} 0 0 {inode} 1\n"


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
        outside = tuple(r for r in SHIPPED_ROOTS if not hr._in_or_above(str(self.root), r))  # noqa: SLF001
        roots = mock.patch.object(hr, "FORBIDDEN_ROOTS", outside)
        roots.start()
        self.addCleanup(roots.stop)
        self.state = self.root / "state"
        self.declarations = self.root / "declared"
        self.declarations.mkdir(mode=0o755)
        self.declarations.chmod(0o755)
        self.config = hr.Config(
            state_dir=str(self.state),
            declaration_dir=str(self.declarations),
            passwd=str(self.root / "passwd"),
            group=str(self.root / "group"),
            proc=str(self.root / "proc"),
            proc_net=str(self.root / "net"),
            docker=str(self.root / "no-docker"),
            owner_uid=OWNER,
        )

    def declare(self, name: str, *lines: str, mode: int = 0o644) -> Path:
        path = self.declarations / name
        path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        path.chmod(mode)
        return path

    def record(
        self, commit: str, sections: hr.Sections | None = None, *, replace: bool = False
    ) -> None:
        record = hr.Record(commit, DECLARED, sections or baseline())
        hr.write_record(self.config, record, replace=replace)


def block(
    name: str,
    *,
    active: str = "active",
    enabled: str = "enabled",
    kind: str = "simple",
    remain: str = "no",
    transient: str = "no",
    load: str = "loaded",
    triggered_by: str = "",
    bus_name: str = "",
) -> str:
    return (
        f"Id={name}\nLoadState={load}\nActiveState={active}\nUnitFileState={enabled}\n"
        f"Type={kind}\nRemainAfterExit={remain}\nTransient={transient}\n"
        f"TriggeredBy={triggered_by}\nBusName={bus_name}\n"
    )


class UnitParsing(unittest.TestCase):
    def test_names_come_from_both_listings_once_and_templates_are_left_out(self) -> None:
        files = (
            "ssh.service enabled enabled\ngetty@.service enabled enabled\nbackup.timer enabled -\n"
            "systemd-journald@.socket static -\nfoo@.timer static -\nbar@.path static -\n"
            "getty@tty1.service enabled enabled\n"
        )
        loaded = (
            "ssh.service loaded active running OpenSSH\nrun-x.service loaded active running x\n"
        )
        self.assertEqual(
            hr.parse_unit_names(files, loaded),
            ["backup.timer", "getty@tty1.service", "run-x.service", "ssh.service"],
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

    def test_a_service_something_else_starts_is_idle_whatever_it_is_doing_unless_failed(
        self,
    ) -> None:
        """A timer of another name, a socket, a path unit or a bus name each start a service."""
        triggers = {
            "other.service": {"triggered_by": "nightly.timer"},
            "sock.service": {"triggered_by": "sock.socket"},
            "watch.service": {"triggered_by": "watch.path"},
            "both.service": {"triggered_by": "a.timer b.socket"},
            "hostnamed.service": {"bus_name": "org.freedesktop.hostname1"},
        }
        for name, how in triggers.items():
            for active in ("active", "inactive"):
                with self.subTest(unit=name, active=active):
                    blocks = hr.parse_property_blocks(block(name, active=active, **how))
                    self.assertEqual(hr.units_section(blocks)[name]["active"], "idle")
            with self.subTest(unit=name, active="failed"):
                blocks = hr.parse_property_blocks(block(name, active="failed", **how))
                self.assertEqual(hr.units_section(blocks)[name]["active"], "failed")

    def test_a_service_nothing_starts_keeps_its_state_and_a_trigger_is_not_a_service(self) -> None:
        blocks = hr.parse_property_blocks(
            block("plain.service", active="inactive")
            + "\n"
            + block("sock.socket", active="active", triggered_by="x.service")
        )
        section = hr.units_section(blocks)
        self.assertEqual(section["plain.service"]["active"], "inactive")
        self.assertEqual(section["sock.socket"]["active"], "active")

    def test_job_lines_name_the_unit_and_summary_lines_are_ignored(self) -> None:
        text = "12 a.service start running\n13 b.target start waiting\n\n2 jobs listed.\n"
        self.assertEqual(hr.parse_job_units(text), ["a.service", "b.target"])
        self.assertEqual(hr.parse_job_units("No jobs running.\n"), [])
        self.assertEqual(hr.parse_job_units(""), [])
        with self.assertRaises(hr.Failure):
            hr.parse_job_units("something else entirely here\n")

    def test_busy_units_are_those_in_transition_or_with_a_job_that_the_record_keeps(self) -> None:
        blocks = hr.parse_property_blocks(
            "\n".join(
                [
                    block("up.service", active="activating"),
                    block("down.service", active="deactivating"),
                    block("reload.service", active="reloading"),
                    block("refresh.service", active="refreshing"),
                    block("steady.service"),
                    block("jobbed.service"),
                    # Left out or folded by rule: what these are doing cannot change a compare.
                    block("run-r1.service", active="activating", transient="yes"),
                    block("user@1000.service", active="activating"),
                    block("nightly.service", active="activating", triggered_by="n.timer"),
                    block("job.service", kind="oneshot", active="activating"),
                    block("dbus.service", active="activating", bus_name="org.x"),
                ]
            )
        )
        jobs = ["jobbed.service", "nightly.service", "run-r1.service", "unlisted.service"]
        self.assertEqual(
            hr.busy_units(blocks, jobs),
            [
                "down.service",
                "jobbed.service",
                "refresh.service",
                "reload.service",
                "unlisted.service",
                "up.service",
            ],
        )
        self.assertEqual(hr.busy_units(blocks[4:5], []), [])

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


class FakeTime:
    """A clock that only moves when the program pauses, so waiting costs no real time."""

    def __init__(self) -> None:
        self.now = 0.0
        self.pauses: list[float] = []

    def clock(self) -> float:
        return self.now

    def pause(self, seconds: float) -> None:
        self.pauses.append(seconds)
        self.now += seconds


class Settling(unittest.TestCase):
    def setUp(self) -> None:
        self.time = FakeTime()
        for name, replacement in (("_clock", self.time.clock), ("_pause", self.time.pause)):
            patcher = mock.patch.object(hr, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.config = hr.Config(settle_seconds=10.0, settle_poll=2.0)

    def test_a_host_that_is_settled_at_once_is_read_once_and_not_waited_for(self) -> None:
        calls: list[int] = []

        def attempt() -> tuple[str, list[str]]:
            calls.append(1)
            return "read", []

        self.assertEqual(hr.wait_until_settled(attempt, self.config, "the units"), "read")
        self.assertEqual((len(calls), self.time.pauses), (1, []))

    def test_a_host_that_settles_later_is_read_again_and_the_last_reading_is_used(self) -> None:
        answers = iter([("one", ["a.service"]), ("two", ["a.service"]), ("three", [])])
        self.assertEqual(
            hr.wait_until_settled(lambda: next(answers), self.config, "the units"), "three"
        )
        self.assertEqual(self.time.pauses, [2.0, 2.0])

    def test_a_host_that_never_settles_fails_naming_the_units_after_the_bound(self) -> None:
        calls: list[int] = []

        def attempt() -> tuple[str, list[str]]:
            calls.append(1)
            return "x", ["b.service", "a.service"]

        with self.assertRaises(hr.Failure) as caught:
            hr.wait_until_settled(attempt, self.config, "the units")
        message = str(caught.exception)
        self.assertIn("b.service", message)
        self.assertIn("a.service", message)
        self.assertIn("10 seconds", message)
        self.assertEqual(len(calls), 6)
        self.assertLessEqual(self.time.now, 12.0)

    def test_a_long_list_of_busy_units_is_cut_to_a_few_names(self) -> None:
        names = [f"u{number:02d}.service" for number in range(15)]
        with self.assertRaises(hr.Failure) as caught:
            hr.wait_until_settled(lambda: ("x", names), self.config, "the units")
        self.assertIn("and 5 more", str(caught.exception))

    def run_units(self, units: list[str], jobs: str) -> hr.Runner:
        def run(argv: Sequence[str]) -> str:
            if argv[1] in ("list-unit-files", "list-units"):
                return "".join(f"{line.splitlines()[0][3:]} enabled\n" for line in units)
            if argv[1] == "show":
                return "\n".join(units)
            if argv[1] == "list-jobs":
                return jobs
            raise AssertionError(argv)

        return run

    def test_collect_units_is_exit_two_material_while_a_unit_is_still_starting(self) -> None:
        run = self.run_units([block("up.service", active="activating")], "")
        with self.assertRaises(hr.Failure) as caught:
            hr.collect_units(self.config, run)
        self.assertIn("up.service", str(caught.exception))

    def test_collect_units_is_exit_two_material_while_a_job_is_pending(self) -> None:
        run = self.run_units([block("a.service")], "5 a.service restart running\n")
        with self.assertRaises(hr.Failure) as caught:
            hr.collect_units(self.config, run)
        self.assertIn("a.service", str(caught.exception))

    def test_collect_units_reads_a_settled_host_whose_on_demand_service_is_running(self) -> None:
        run = self.run_units(
            [
                block("a.service"),
                block("nightly.service", active="activating", triggered_by="n.timer"),
            ],
            "9 nightly.service start running\n",
        )
        self.assertEqual(
            hr.collect_units(self.config, run),
            {
                "a.service": {"active": "active", "enabled": "enabled"},
                "nightly.service": {"active": "idle", "enabled": "enabled"},
            },
        )

    def test_containers_are_read_again_while_one_is_restarting(self) -> None:
        docker = Path(tempfile.mkdtemp()) / "docker"
        docker.write_text("", encoding="utf-8")
        self.addCleanup(docker.unlink)
        states = iter(["restarting", "restarting", "running"])
        labels = {"com.docker.compose.project": "web", "com.docker.compose.service": "app"}

        def run(argv: Sequence[str]) -> str:
            if "ls" in argv:
                return "id1\n"
            return json.dumps(
                {"labels": labels, "image": "i", "image_id": "sha256:a", "state": next(states)}
            )

        config = hr.Config(docker=str(docker), settle_seconds=10.0, settle_poll=2.0)
        projects, services = hr.collect_compose(config, run)
        self.assertEqual(projects, {"web": {}})
        self.assertEqual(services["web/app"]["states"], "running")
        self.assertEqual(self.time.pauses, [2.0, 2.0])

    def test_a_container_that_keeps_restarting_is_a_failure_naming_it(self) -> None:
        docker = Path(tempfile.mkdtemp()) / "docker"
        docker.write_text("", encoding="utf-8")
        self.addCleanup(docker.unlink)
        labels = {"com.docker.compose.project": "web", "com.docker.compose.service": "app"}

        def run(argv: Sequence[str]) -> str:
            if "ls" in argv:
                return "id1\n"
            line = {"labels": labels, "image": "i", "image_id": "sha256:a", "state": "restarting"}
            return json.dumps(line)

        config = hr.Config(docker=str(docker), settle_seconds=4.0, settle_poll=2.0)
        with self.assertRaises(hr.Failure) as caught:
            hr.collect_compose(config, run)
        self.assertIn("web/app", str(caught.exception))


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
        tcp = (
            PORT_HEADER
            + socket_row(0, "00000000:0016", "0A", 11)
            + socket_row(1, "0100007F:1F90", "0A", 12)
            + socket_row(2, "0100007F:B000", "0A", 13)
            + socket_row(3, "0100007F:0050", "01", 14)
        )
        owned = {11: [SERVICE_GROUP], 12: [SERVICE_GROUP], 13: [SERVICE_GROUP], 14: [SERVICE_GROUP]}
        self.assertEqual(
            sorted(hr.ports_section("tcp", tcp, owned)), ["tcp 0.0.0.0:22", "tcp 127.0.0.1:8080"]
        )

    def test_ipv6_and_udp_tables_are_read(self) -> None:
        tcp6 = PORT_HEADER + socket_row(0, "00000000000000000000000001000000:0016", "0A", 21)
        udp = PORT_HEADER + socket_row(0, "00000000:0044", "07", 22)
        owned = {21: [SERVICE_GROUP], 22: [SERVICE_GROUP]}
        self.assertEqual(list(hr.ports_section("tcp6", tcp6, owned)), ["tcp6 [::1]:22"])
        self.assertEqual(list(hr.ports_section("udp", udp, owned)), ["udp 0.0.0.0:68"])

    def test_an_unreadable_row_is_a_failure(self) -> None:
        for text in (
            "header\n  0: zz:zz 0:0 0A 0:0 00:0 0 0 7\n",
            "header\n  0: 00000000:0016 0:0 0A\n",
            "header\n  0: 00000000:0016 0:0 0A 0:0 00:0 0 0 0 notanumber\n",
        ):
            with self.subTest(text=text), self.assertRaises(hr.Failure):
                hr.ports_section("tcp", text, {})

    def test_only_a_port_a_system_service_owns_is_recorded(self) -> None:
        """A forward a login opened, a container's own port and an unowned socket are left out."""
        tcp = PORT_HEADER + "".join(
            socket_row(number, f"0100007F:{port:04X}", "0A", inode)
            for number, (port, inode) in enumerate(
                [(22, 31), (6010, 32), (8080, 33), (9000, 34), (9001, 35), (9002, 36)]
            )
        )
        owned: dict[int, list[str]] = {
            31: ["/system.slice/ssh.service"],
            32: ["/user.slice/user-1000.slice/session-3.scope"],
            33: ["/system.slice/docker-0123.scope"],
            34: [],
            35: [""],
            36: ["/user.slice/user-0.slice/session-1.scope", "/system.slice/ssh.service"],
        }
        self.assertEqual(
            sorted(hr.ports_section("tcp", tcp, owned)),
            ["tcp 127.0.0.1:22", "tcp 127.0.0.1:9002"],
        )

    def test_which_control_groups_count_as_a_system_service(self) -> None:
        yes = (
            "/system.slice/ssh.service",
            "/system.slice/getty@tty1.service",
            "/init.scope",
            "/docker/abc123/system.slice/ssh.service",
            "/docker/abc123/init.scope",
        )
        no = (
            "",
            "/",
            "/user.slice/user-1000.slice/session-3.scope",
            "/user.slice/user-1000.slice/user@1000.service/app.slice/x.service",
            "/user.slice/user-0.slice/session-1.scope",
            "/system.slice/docker-0123.scope",
            "/system.slice/docker.service/docker-0123.scope",
            "/system.slice",
            "/machine.slice/libpod-9.scope",
        )
        for group in yes:
            with self.subTest(group=group):
                self.assertTrue(hr.owner_is_system_service(group))
        for group in no:
            with self.subTest(group=group):
                self.assertFalse(hr.owner_is_system_service(group))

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

    def test_a_record_made_with_no_files_reads_back_and_holds_no_files(self) -> None:
        sections = baseline()
        sections["files"] = {}
        record = hr.Record(COMMIT_A, (), sections, files_compared=False)
        self.assertEqual(hr.parse_record(hr.canonical(record), COMMIT_A), record)
        document = json.loads(hr.canonical(record))
        document["sections"]["files"] = baseline()["files"]
        with self.assertRaises(hr.Failure):
            hr.parse_record(json.dumps(document), COMMIT_A)

    def test_a_record_that_is_not_exactly_the_written_shape_is_refused(self) -> None:
        good = json.loads(hr.canonical(hr.Record(COMMIT_A, DECLARED, baseline())))
        self.assertEqual(hr.parse_record(json.dumps(good), COMMIT_A).files_compared, True)
        broken: list[Callable[[dict[str, object]], None]] = [
            lambda d: d.update(schema=1),
            lambda d: d.update(files_compared=False),
            lambda d: d.update(files_compared="yes"),
            lambda d: d.update(declared_dirs=[]),
            lambda d: d.update(declared_dirs=["/var/lib"]),
            lambda d: d.__delitem__("files_compared"),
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
                "upgraded package foo:amd64 2.0 -> 2.1",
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

    def test_a_package_that_changed_version_is_named_by_the_direction_of_the_change(self) -> None:
        for was, now, line in (
            ("2.0", "2.1", "upgraded package foo:amd64 2.0 -> 2.1"),
            ("2.1", "2.0", "downgraded package foo:amd64 2.1 -> 2.0"),
            ("1.0-1", "1.0-1+deb13u1", "upgraded package foo:amd64 1.0-1 -> 1.0-1+deb13u1"),
            ("1:0.9", "2.0", "downgraded package foo:amd64 1:0.9 -> 2.0"),
            ("1.0", "1.00", "changed package foo:amd64 version 1.0 -> 1.00"),
        ):
            with self.subTest(was=was, now=now):
                before, after = baseline(), baseline()
                before["packages"]["foo:amd64"]["version"] = was
                after["packages"]["foo:amd64"]["version"] = now
                self.assertEqual(hr.diff_sections(before, after), [line])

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


class Versions(unittest.TestCase):
    def test_debian_version_order(self) -> None:
        ordered = (
            "0.9",
            "1.0~rc1",
            "1.0~rc2",
            "1.0",
            "1.0-1",
            "1.0-1+deb13u1",
            "1.0-2",
            "1.0+b1",
            "1.0.1",
            "1.1",
            "1.10",
            "1.a",
            "2.0",
            "1:0.1",
            "1:0.1-1",
            "2:0.0",
        )
        for index, low in enumerate(ordered):
            for high in ordered[index + 1 :]:
                with self.subTest(low=low, high=high):
                    self.assertEqual(hr.compare_versions(low, high), -1)
                    self.assertEqual(hr.compare_versions(high, low), 1)
        for same in ("1.0", "1.00", "1.0-0", "0:1.0"):
            with self.subTest(same=same):
                self.assertEqual(hr.compare_versions("1.0", same), 0)


class Commands(Sandbox):
    def setUp(self) -> None:
        super().setUp()
        self.managed = self.root / "managed"
        self.managed.mkdir()
        self.declare("test.dirs", str(self.managed))

    def compare(
        self, factory: Callable[[Sequence[str]], Mapping[str, hr.Collector]], commit: str = COMMIT_A
    ) -> tuple[int, str]:
        out = io.StringIO()
        return hr.command_compare(self.config, commit, factory, out), out.getvalue()

    def make_record(
        self, factory: Callable[[Sequence[str]], Mapping[str, hr.Collector]] | None = None
    ) -> None:
        hr.command_record(self.config, COMMIT_A, factory or fixed(baseline()), replace=True)

    def test_record_then_compare_on_an_unchanged_host_is_clean(self) -> None:
        self.assertEqual(hr.command_record(self.config, COMMIT_A, fixed(baseline())), 0)
        self.assertEqual(self.compare(fixed(baseline())), (0, "clean\n"))

    def test_an_added_unit_is_named_and_the_exit_is_one(self) -> None:
        for unit in ("foo.timer", "other.service", "x.socket"):
            with self.subTest(unit=unit):
                self.make_record()
                now = baseline()
                now["units"][unit] = {"active": "active", "enabled": "enabled"}
                self.assertEqual(self.compare(fixed(now)), (1, f"added unit {unit}\n"))

    def test_a_changed_file_is_named_and_the_exit_is_one(self) -> None:
        for path, mode in (("/etc/x", "0600"), ("/etc/x", "0666"), ("/etc/d", "0700")):
            with self.subTest(path=path, mode=mode):
                self.make_record()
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
                self.make_record()
                now = baseline()
                del now["packages"][package]
                self.assertEqual(self.compare(fixed(now)), (1, f"missing package {package}\n"))

    def test_a_collector_that_crashes_is_a_failure_and_never_clean(self) -> None:
        self.make_record()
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
        self.make_record()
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
        first = self.root / "first"
        second = self.root / "second"
        first.mkdir()
        second.mkdir()
        (self.declarations / "test.dirs").unlink()
        self.declare("one.dirs", str(first))
        directories = hr.read_declarations(self.config)
        self.make_record()
        seen: list[Sequence[str]] = []

        def factory(dirs: Sequence[str]) -> Mapping[str, hr.Collector]:
            seen.append(dirs)
            return fixed(baseline())(dirs)

        self.declare("two.dirs", str(second))
        self.assertEqual(self.compare(factory)[0], 0)
        self.assertEqual(directories, [str(first)])
        self.assertEqual(list(seen[0]), [str(first)])

    def test_a_second_record_of_a_commit_is_refused_unless_replace_is_given(self) -> None:
        self.make_record()
        before = (self.state / f"{COMMIT_A}.json").read_bytes()
        dirty = baseline()
        dirty["packages"] = {}
        with self.assertRaises(hr.Failure) as caught:
            hr.command_record(self.config, COMMIT_A, fixed(dirty))
        self.assertIn("--replace", str(caught.exception))
        self.assertEqual((self.state / f"{COMMIT_A}.json").read_bytes(), before)
        self.assertEqual(self.compare(fixed(baseline())), (0, "clean\n"))
        hr.command_record(self.config, COMMIT_A, fixed(dirty), replace=True)
        self.assertEqual(self.compare(fixed(dirty)), (0, "clean\n"))

    def test_the_refusal_comes_before_anything_is_collected(self) -> None:
        self.make_record()
        with self.assertRaises(hr.Failure):
            hr.command_record(
                self.config, COMMIT_A, crashing(baseline(), "units", RuntimeError("x"))
            )

    def test_a_record_with_no_declaration_is_refused_unless_no_files_is_given(self) -> None:
        for setup in ("no directory", "empty directory", "only comments"):
            with self.subTest(setup=setup):
                for entry in self.declarations.iterdir():
                    entry.unlink()
                if setup == "no directory":
                    self.declarations.rmdir()
                elif setup == "only comments":
                    self.declare("c.dirs", "# nothing is managed here")
                with self.assertRaises(hr.Failure):
                    hr.command_record(self.config, COMMIT_A, fixed(baseline()))
                self.assertFalse(self.state.exists() and any(self.state.iterdir()))
                if setup == "no directory":
                    self.declarations.mkdir(mode=0o755)
                    self.declarations.chmod(0o755)

    def test_no_files_makes_a_record_that_compare_never_calls_clean(self) -> None:
        (self.declarations / "test.dirs").unlink()
        none = baseline()
        none["files"] = {}
        hr.command_record(self.config, COMMIT_A, fixed(none), no_files=True)
        stored = hr.read_record(self.config, COMMIT_A)
        self.assertEqual((stored.declared_dirs, stored.files_compared), ((), False))
        code, text = self.compare(fixed(none))
        self.assertEqual((code, text), (2, f"{hr.NOT_COMPARED}\n"))
        self.assertNotIn("clean", text)
        # What else differs is still named, and the exit stays 2.
        now = copy_of(none)
        del now["packages"]["bar:amd64"]
        code, text = self.compare(fixed(now))
        self.assertEqual((code, text), (2, f"missing package bar:amd64\n{hr.NOT_COMPARED}\n"))

    def test_a_declared_directory_that_is_absent_at_record_time_is_named_and_refused(self) -> None:
        self.declare("typo.dirs", str(self.root / "managd"))
        with self.assertRaises(hr.Failure) as caught:
            hr.command_record(self.config, COMMIT_A, fixed(baseline()))
        self.assertIn("managd", str(caught.exception))
        self.assertFalse(self.state.exists() and any(self.state.iterdir()))

    def test_a_declared_link_counts_as_present_even_when_it_dangles(self) -> None:
        link = self.root / "dangling"
        link.symlink_to(self.root / "nowhere")
        self.declare("l.dirs", str(link))
        self.assertEqual(hr.command_record(self.config, COMMIT_A, fixed(baseline())), 0)

    def test_a_files_section_that_is_empty_now_is_a_difference_not_a_failure(self) -> None:
        self.make_record()
        gone = baseline()
        gone["files"] = {}
        self.assertEqual(self.compare(fixed(gone))[0], 1)


class Declarations(Sandbox):
    def test_directories_come_from_every_dirs_file_sorted_once_each(self) -> None:
        self.declare("b.dirs", "# a comment", "", "/usr/local/sbin")
        self.declare("a.dirs", "/etc/sudoers.d", "/usr/local/sbin")
        self.assertEqual(hr.read_declarations(self.config), ["/etc/sudoers.d", "/usr/local/sbin"])

    def test_no_declaration_directory_is_a_failure(self) -> None:
        self.declarations.rmdir()
        with self.assertRaises(hr.Failure):
            hr.read_declarations(self.config)
        absent_parent = hr.Config(declaration_dir=str(self.root / "nope" / "d"), owner_uid=OWNER)
        with self.assertRaises(hr.Failure):
            hr.read_declarations(absent_parent)

    def test_an_empty_declaration_directory_reads_as_no_directories(self) -> None:
        self.assertEqual(hr.read_declarations(self.config), [])

    def test_an_entry_that_is_not_a_valid_dirs_file_is_an_error_naming_it(self) -> None:
        for name in ("ignored.txt", "Upper.dirs", ".hidden.dirs", "role.dirs.bak", "-x.dirs", "d"):
            with self.subTest(name=name):
                for entry in self.declarations.iterdir():
                    entry.unlink() if entry.is_file() else entry.rmdir()
                self.declare("good.dirs", "/etc/sudoers.d")
                if name == "d":
                    (self.declarations / name).mkdir()
                else:
                    self.declare(name, "/etc/never")
                with self.assertRaises(hr.Failure) as caught:
                    hr.read_declarations(self.config)
                self.assertIn(name, str(caught.exception))

    @mock.patch.object(hr, "FORBIDDEN_ROOTS", SHIPPED_ROOTS)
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
            "/var/lib",
            "/var/lib/docker",
            "/etc/with space",
            "/etc/new\nline",
        ):
            with self.subTest(path=path):
                self.assertFalse(hr.valid_directory(path))
                self.declare("x.dirs", path)
                with self.assertRaises(hr.Failure):
                    hr.read_declarations(self.config)

    def test_a_parent_of_a_forbidden_root_or_of_the_store_is_refused(self) -> None:
        """`/var/lib` holds `/var/lib/docker` and the store, and a walk of it would enter both."""
        with mock.patch.object(hr, "FORBIDDEN_ROOTS", SHIPPED_ROOTS):
            self.assertFalse(hr.valid_directory("/var/lib"))
            self.assertTrue(hr.valid_directory("/var/lib/branchleft"))
        store = str(self.state)
        above = str(self.state.parent)
        self.assertFalse(hr.valid_directory(above, (store,)))
        self.assertFalse(hr.valid_directory(store + "/x", (store,)))
        self.assertTrue(hr.valid_directory(above + "x/y", (store,)))
        self.declare("p.dirs", above)
        with self.assertRaises(hr.Failure):
            hr.read_declarations(self.config)

    @mock.patch.object(hr, "FORBIDDEN_ROOTS", SHIPPED_ROOTS)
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


class SocketOwners(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.proc = Path(tmp.name)

    def process(self, pid: str, sockets: Sequence[int], cgroup: str | None) -> None:
        (self.proc / pid / "fd").mkdir(parents=True)
        for number, inode in enumerate(sockets):
            (self.proc / pid / "fd" / str(number + 3)).symlink_to(f"socket:[{inode}]")
        (self.proc / pid / "fd" / "0").symlink_to("/dev/null")
        if cgroup is not None:
            (self.proc / pid / "cgroup").write_text(cgroup, encoding="utf-8")

    def test_each_wanted_socket_is_matched_to_the_control_group_of_every_holder(self) -> None:
        self.process("10", [1, 2], "0::/system.slice/a.service\n")
        self.process("11", [2], "12:cpu:/x\n0::/user.slice/session-1.scope\n")
        self.process("12", [9], "0::/system.slice/other.service\n")
        (self.proc / "self").mkdir()
        (self.proc / "stat").write_text("x", encoding="utf-8")
        owners = hr.socket_owners(str(self.proc), {1, 2, 3})
        self.assertEqual(
            owners,
            {
                1: ["/system.slice/a.service"],
                2: ["/system.slice/a.service", "/user.slice/session-1.scope"],
            },
        )

    def test_a_process_that_cannot_be_read_is_skipped_and_nothing_is_read_without_a_wish(
        self,
    ) -> None:
        self.process("10", [1], None)
        (self.proc / "11").mkdir()
        self.process("12", [1], "0::/system.slice/a.service\n")
        self.assertEqual(hr.socket_owners(str(self.proc), {1}), {1: ["/system.slice/a.service"]})
        absent = str(self.proc / "absent")
        self.assertEqual(hr.socket_owners(absent, set()), {})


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

    def test_a_file_that_is_not_the_one_that_was_listed_is_refused(self) -> None:
        """The device and inode of what was opened are held against what was listed."""
        (self.managed / "listed").write_text("a", encoding="utf-8")
        (self.managed / "swapped").write_text("b", encoding="utf-8")
        parent = os.open(self.managed, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        listed = os.lstat("listed", dir_fd=parent)
        swapped = os.lstat("swapped", dir_fd=parent)
        self.assertEqual(len(hr._digest(parent, "listed", listed, "x")), 64)  # noqa: SLF001
        with self.assertRaises(hr.Failure) as caught:
            hr._digest(parent, "swapped", listed, "x")  # noqa: SLF001
        self.assertIn("changed while it was being read", str(caught.exception))
        with self.assertRaises(hr.Failure):
            hr._digest(parent, "listed", swapped, "x")  # noqa: SLF001

    def test_a_directory_that_is_not_the_one_that_was_listed_is_refused(self) -> None:
        (self.managed / "listed").mkdir()
        (self.managed / "swapped").mkdir()
        parent = os.open(self.managed, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, parent)
        listed = os.lstat("listed", dir_fd=parent)
        walk = hr._Walk({}, hr._Owners(), listed.st_dev, ())  # noqa: SLF001
        walk._into(parent, "listed", listed, "/x/listed", 0)  # noqa: SLF001
        with self.assertRaises(hr.Failure) as caught:
            walk._into(parent, "swapped", listed, "/x/swapped", 0)  # noqa: SLF001
        self.assertIn("changed while it was being read", str(caught.exception))

    def test_the_parent_of_a_forbidden_root_is_walked_without_entering_the_root(self) -> None:
        for name in ("docker", "host-record", "ordinary"):
            (self.managed / name).mkdir()
            (self.managed / name / "inside").write_text("x", encoding="utf-8")
        forbidden = (str(self.managed / "docker"),)
        with mock.patch.object(hr, "FORBIDDEN_ROOTS", (*hr.FORBIDDEN_ROOTS, *forbidden)):
            section = hr.collect_files([str(self.managed)], (str(self.managed / "host-record"),))
        self.assertEqual(
            sorted(Path(key).relative_to(self.managed).as_posix() for key in section),
            [".", "ordinary", "ordinary/inside"],
        )

    def test_the_entry_limit_is_checked_before_a_directory_is_sorted(self) -> None:
        for number in range(10):
            (self.managed / f"f{number}").write_text("x", encoding="utf-8")
        refuse = mock.patch.object(hr, "sorted", side_effect=AssertionError("sorted"), create=True)
        with mock.patch.object(hr, "MAX_ENTRIES", 3), refuse, self.assertRaises(hr.Failure):
            self.walk(self.managed)

    def test_a_file_over_the_size_bound_is_named_and_a_failure(self) -> None:
        (self.managed / "big.bin").write_bytes(b"x" * 100)
        with mock.patch.object(hr, "MAX_FILE_BYTES", 99), self.assertRaises(hr.Failure) as caught:
            self.walk(self.managed)
        self.assertIn(str(self.managed / "big.bin"), str(caught.exception))
        with mock.patch.object(hr, "MAX_FILE_BYTES", 100):
            self.assertIn(str(self.managed / "big.bin"), self.walk(self.managed))

    def test_a_file_that_takes_too_long_to_read_is_named_and_a_failure(self) -> None:
        (self.managed / "slow.bin").write_bytes(b"x" * 100)
        ticks = iter(range(0, 1000, 30))
        with (
            mock.patch.object(hr, "_clock", lambda: float(next(ticks))),
            mock.patch.object(hr, "CHUNK", 10),
            self.assertRaises(hr.Failure) as caught,
        ):
            self.walk(self.managed)
        self.assertIn(str(self.managed / "slow.bin"), str(caught.exception))
        self.assertIn("seconds", str(caught.exception))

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
    def names(self) -> list[str]:
        return sorted(p.name for p in self.state.iterdir())

    def test_a_record_is_written_whole_with_mode_0600_in_a_0700_directory(self) -> None:
        self.record(COMMIT_A)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        path = self.state / f"{COMMIT_A}.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.state / hr.INDEX_NAME).stat().st_mode), 0o600)
        self.assertEqual(hr.read_record(self.config, COMMIT_A).sections, baseline())
        self.assertEqual(self.names(), sorted([path.name, hr.INDEX_NAME]))

    def test_the_last_keep_records_are_kept_and_older_ones_removed(self) -> None:
        self.config = hr.Config(**{**self.config.__dict__, "keep": 3})
        commits = [f"{number:040x}" for number in range(1, 7)]
        for commit in commits:
            self.record(commit)
        self.record(f"{7:040x}")
        self.assertEqual(hr.list_commits(self.config), [f"{7:040x}", commits[5], commits[4]])
        self.assertEqual(len(self.names()), 4)

    def test_the_order_never_depends_on_the_age_of_a_file(self) -> None:
        """A clock that steps back, or a touched file, must not change which records go."""
        self.config = hr.Config(**{**self.config.__dict__, "keep": 2})
        commits = [f"{number:040x}" for number in range(1, 5)]
        for index, commit in enumerate(commits):
            self.record(commit)
            # The newer the record, the older its file claims to be.
            stamp = (10 - index) * 10**9
            os.utime(self.state / f"{commit}.json", ns=(stamp, stamp))
        self.assertEqual(hr.list_commits(self.config), [commits[3], commits[2]])
        self.record(f"{5:040x}")
        self.assertEqual(hr.list_commits(self.config), [f"{5:040x}", commits[3]])

    def test_a_pinned_record_is_never_pruned_however_many_follow_it(self) -> None:
        self.config = hr.Config(**{**self.config.__dict__, "keep": 2})
        good = f"{1:040x}"
        self.record(good)
        hr.pin_record(self.config, good)
        for number in range(2, 15):
            self.record(f"{number:040x}")
        listed = hr.list_commits(self.config)
        self.assertIn(good, listed)
        self.assertEqual(listed[:2], [f"{14:040x}", f"{13:040x}"])
        self.assertEqual(len(listed), 3)
        self.assertEqual(hr.read_record(self.config, good).sections, baseline())

    def test_an_unpinned_record_is_pruned_by_the_next_record(self) -> None:
        self.config = hr.Config(**{**self.config.__dict__, "keep": 1})
        self.record(COMMIT_A)
        hr.pin_record(self.config, COMMIT_A)
        self.record(COMMIT_B)
        self.assertEqual(hr.list_commits(self.config), [COMMIT_B, COMMIT_A])
        hr.unpin_record(self.config, COMMIT_A)
        self.assertEqual(hr.list_commits(self.config), [COMMIT_B, COMMIT_A])
        self.record("c" * 40)
        self.assertEqual(hr.list_commits(self.config), ["c" * 40])

    def test_pins_are_listed_and_are_idempotent(self) -> None:
        self.record(COMMIT_A)
        self.record(COMMIT_B)
        hr.pin_record(self.config, COMMIT_A)
        hr.pin_record(self.config, COMMIT_A)
        self.assertEqual(hr.list_entries(self.config), [(COMMIT_B, False), (COMMIT_A, True)])
        hr.unpin_record(self.config, COMMIT_A)
        hr.unpin_record(self.config, COMMIT_A)
        self.assertEqual(hr.list_entries(self.config), [(COMMIT_B, False), (COMMIT_A, False)])

    def test_a_commit_with_no_record_cannot_be_pinned_and_a_mistyped_unpin_is_refused(self) -> None:
        self.record(COMMIT_A)
        with self.assertRaises(hr.Failure):
            hr.pin_record(self.config, COMMIT_B)
        with self.assertRaises(hr.Failure):
            hr.unpin_record(self.config, COMMIT_B)

    def test_only_a_few_records_can_be_pinned(self) -> None:
        self.config = hr.Config(**{**self.config.__dict__, "keep": 2 * hr.MAX_PINS})
        commits = [f"{number:040x}" for number in range(hr.MAX_PINS + 1)]
        for commit in commits:
            self.record(commit)
        for commit in commits[: hr.MAX_PINS]:
            hr.pin_record(self.config, commit)
        with self.assertRaises(hr.Failure):
            hr.pin_record(self.config, commits[-1])

    def test_a_record_of_a_commit_is_not_replaced_unless_asked_and_never_when_pinned(self) -> None:
        self.record(COMMIT_A)
        changed = baseline()
        changed["packages"] = {}
        with self.assertRaises(hr.Failure):
            self.record(COMMIT_A, changed)
        self.assertEqual(hr.read_record(self.config, COMMIT_A).sections, baseline())
        self.record(COMMIT_A, changed, replace=True)
        self.assertEqual(hr.read_record(self.config, COMMIT_A).sections["packages"], {})
        self.assertEqual(hr.list_commits(self.config), [COMMIT_A])
        hr.pin_record(self.config, COMMIT_A)
        with self.assertRaises(hr.Failure) as caught:
            self.record(COMMIT_A, baseline(), replace=True)
        self.assertIn("pinned", str(caught.exception))
        self.assertEqual(hr.read_record(self.config, COMMIT_A).sections["packages"], {})

    def test_a_replaced_record_becomes_the_newest(self) -> None:
        self.record(COMMIT_A)
        self.record(COMMIT_B)
        self.record(COMMIT_A, replace=True)
        self.assertEqual(hr.list_commits(self.config), [COMMIT_A, COMMIT_B])

    def test_the_record_just_written_is_never_the_one_dropped(self) -> None:
        for keep in (1, 0, -3):
            with self.subTest(keep=keep):
                self.config = hr.Config(**{**self.config.__dict__, "keep": keep})
                self.record(COMMIT_A, replace=True)
                os.utime(self.state / f"{COMMIT_A}.json", ns=(10**18, 10**18))
                self.record(COMMIT_B, replace=True)
                self.assertEqual(hr.list_commits(self.config)[0], COMMIT_B)

    def test_files_that_are_not_records_are_left_alone(self) -> None:
        self.record(COMMIT_A)
        (self.state / "notes.txt").write_text("x", encoding="utf-8")
        self.config = hr.Config(**{**self.config.__dict__, "keep": 1})
        self.record(COMMIT_B)
        self.assertTrue((self.state / "notes.txt").exists())

    def test_a_record_file_the_index_does_not_know_ranks_last_and_is_pruned_first(self) -> None:
        self.config = hr.Config(**{**self.config.__dict__, "keep": 2})
        self.record(COMMIT_A)
        (self.state / hr.INDEX_NAME).unlink()
        self.record(COMMIT_B)
        self.assertEqual(hr.list_commits(self.config), [COMMIT_B, COMMIT_A])
        self.record("c" * 40)
        self.assertEqual(hr.list_commits(self.config), ["c" * 40, COMMIT_B])

    def test_a_half_written_file_from_a_crash_is_removed_and_never_listed(self) -> None:
        self.record(COMMIT_A)
        leftover = self.state / f"{hr.TEMP_PREFIX}{COMMIT_B}"
        leftover.write_text("{half", encoding="utf-8")
        (self.state / f"{hr.TEMP_PREFIX}{hr.INDEX_NAME}").write_text("{half", encoding="utf-8")
        self.assertEqual(hr.list_commits(self.config), [COMMIT_A])
        self.record(COMMIT_B)
        self.assertFalse(leftover.exists())
        self.assertEqual(
            self.names(), sorted([hr.INDEX_NAME, f"{COMMIT_A}.json", f"{COMMIT_B}.json"])
        )

    def test_a_crash_while_writing_leaves_the_old_record_and_no_temporary_file(self) -> None:
        self.record(COMMIT_A)
        before = (self.state / f"{COMMIT_A}.json").read_bytes()
        index = (self.state / hr.INDEX_NAME).read_bytes()
        with (
            mock.patch.object(os, "rename", side_effect=OSError("disk")),
            self.assertRaises(OSError),
        ):
            hr.write_record(
                self.config, hr.Record(COMMIT_A, DECLARED, empty_sections()), replace=True
            )
        self.assertEqual((self.state / f"{COMMIT_A}.json").read_bytes(), before)
        self.assertEqual((self.state / hr.INDEX_NAME).read_bytes(), index)
        self.assertEqual(self.names(), sorted([hr.INDEX_NAME, f"{COMMIT_A}.json"]))

    def test_a_crash_while_writing_the_index_leaves_a_usable_store(self) -> None:
        self.record(COMMIT_A)
        real = os.rename

        def fail_on_index(src: str, dst: str, **kwargs: int) -> None:
            if dst == hr.INDEX_NAME:
                raise OSError("disk")
            real(src, dst, **kwargs)

        with mock.patch.object(os, "rename", fail_on_index), self.assertRaises(OSError):
            self.record(COMMIT_B)
        # The record file landed and the index did not: it ranks last until it is recorded again.
        self.assertEqual(hr.list_commits(self.config), [COMMIT_A, COMMIT_B])
        self.record(COMMIT_B, replace=True)
        self.assertEqual(hr.list_commits(self.config), [COMMIT_B, COMMIT_A])

    def test_a_second_writer_is_refused_while_one_holds_the_store(self) -> None:
        self.record(COMMIT_A)
        holder = hr._open_store(self.config, create=False)  # noqa: SLF001
        self.addCleanup(os.close, holder)
        import fcntl

        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(hr.Failure):
            self.record(COMMIT_B)
        with self.assertRaises(hr.Failure):
            hr.pin_record(self.config, COMMIT_A)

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

    def test_an_index_that_is_not_exactly_what_the_program_writes_is_refused(self) -> None:
        self.record(COMMIT_A)
        index = self.state / hr.INDEX_NAME
        good = json.loads(index.read_text(encoding="utf-8"))
        broken: list[Callable[[dict[str, object]], None]] = [
            lambda d: d.update(schema=9),
            lambda d: d.update(extra=1),
            lambda d: d.update(sequence=-1),
            lambda d: d.update(sequence="1"),
            lambda d: d.update(records={"not-a-commit": 1}),
            lambda d: d.update(records={COMMIT_A: 0}),
            lambda d: d.update(records={COMMIT_A: True}),
            lambda d: d.update(records={COMMIT_A: 99}),
            lambda d: d.update(pins=[COMMIT_A, COMMIT_A]),
            lambda d: d.update(pins=["x"]),
            lambda d: d.update(pins=COMMIT_A),
        ]
        for number, damage in enumerate(broken):
            document = json.loads(json.dumps(good))
            damage(document)
            index.write_text(json.dumps(document), encoding="utf-8")
            index.chmod(0o600)
            with self.subTest(case=number):
                with self.assertRaises(hr.Failure):
                    hr.list_commits(self.config)
                with self.assertRaises(hr.Failure):
                    self.record(COMMIT_B)
        index.write_text("{not json", encoding="utf-8")
        with self.assertRaises(hr.Failure):
            hr.list_commits(self.config)

    def test_an_index_others_can_read_or_that_is_a_link_is_refused(self) -> None:
        self.record(COMMIT_A)
        index = self.state / hr.INDEX_NAME
        index.chmod(0o644)
        with self.assertRaises(hr.Failure):
            hr.list_commits(self.config)
        index.chmod(0o600)
        real = self.root / "real-index"
        real.write_bytes(index.read_bytes())
        real.chmod(0o600)
        index.unlink()
        index.symlink_to(real)
        with self.assertRaises(hr.Failure):
            hr.list_commits(self.config)

    def test_listing_a_missing_store_is_a_failure(self) -> None:
        with self.assertRaises(hr.Failure):
            hr.list_commits(self.config)


class MainProgram(Sandbox):
    """The whole program through `main`, reading fixtures where it would read the host."""

    def setUp(self) -> None:
        super().setUp()
        (self.root / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
        (self.root / "group").write_text("root:x:0:\n", encoding="utf-8")
        self.net = self.root / "net"
        self.net.mkdir()
        self.proc = self.root / "proc"
        self.proc.mkdir()
        self.sockets: list[tuple[str, int, str]] = [
            ("00000000:0016", 777, "/system.slice/ssh.service")
        ]
        self.write_net()
        (self.net / "udp").write_text(PORT_HEADER, encoding="ascii")
        self.managed = self.root / "managed"
        self.managed.mkdir()
        (self.managed / "conf").write_text("one\n", encoding="utf-8")
        self.declare("test.dirs", str(self.managed))
        self.packages = "foo\tamd64\t1.0\tii \nbar\tamd64\t2.0\tii \n"
        self.units = [block("ssh.service"), block("backup.timer")]

    def write_net(self) -> None:
        """Write the listening sockets of `self.sockets`, each held by a process in its group."""
        rows = "".join(
            socket_row(number, local, "0A", inode)
            for number, (local, inode, _group) in enumerate(self.sockets)
        )
        (self.net / "tcp").write_text(PORT_HEADER + rows, encoding="ascii")
        for old in self.proc.iterdir():
            shutil.rmtree(old)
        for number, (_local, inode, group) in enumerate(self.sockets):
            (self.proc / str(100 + number) / "fd").mkdir(parents=True)
            (self.proc / str(100 + number) / "fd" / "3").symlink_to(f"socket:[{inode}]")
            (self.proc / str(100 + number) / "cgroup").write_text(f"0::{group}\n", encoding="utf-8")

    def run_fake(self, argv: Sequence[str]) -> str:
        if argv[1] == "list-unit-files" or argv[1] == "list-units":
            return "ssh.service enabled\nbackup.timer enabled\n"
        if argv[1] == "list-jobs":
            return ""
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

    def test_a_login_owned_port_is_no_difference_and_a_service_owned_one_is(self) -> None:
        self.assertEqual(self.main("record", COMMIT_A)[0], 0)
        self.sockets.append(("0100007F:179A", 888, "/user.slice/user-1000.slice/session-3.scope"))
        self.sockets.append(("0100007F:1F90", 889, "/system.slice/docker-abc.scope"))
        self.write_net()
        self.assertEqual(self.main("compare", COMMIT_A), (0, "clean\n", ""))
        self.sockets.append(("0100007F:2328", 890, "/system.slice/app.service"))
        self.write_net()
        self.assertEqual(self.main("compare", COMMIT_A)[:2], (1, "added port tcp 127.0.0.1:9000\n"))

    def test_a_socket_with_no_process_that_can_be_read_is_not_recorded(self) -> None:
        self.sockets.append(("0100007F:2328", 891, "/system.slice/app.service"))
        self.write_net()
        shutil.rmtree(self.proc / "101" / "fd")
        (self.proc / "101" / "fd").write_text("not a directory", encoding="utf-8")
        self.assertEqual(self.main("record", COMMIT_A)[0], 0)
        stored = hr.read_record(self.config, COMMIT_A)
        self.assertEqual(list(stored.sections["ports"]), ["tcp 0.0.0.0:22"])

    def test_a_package_the_host_upgraded_is_named_as_an_upgrade_and_still_exits_one(self) -> None:
        self.assertEqual(self.main("record", COMMIT_A)[0], 0)
        self.packages = "foo\tamd64\t1.1\tii \nbar\tamd64\t2.0\tii \n"
        self.assertEqual(
            self.main("compare", COMMIT_A)[:2], (1, "upgraded package foo:amd64 1.0 -> 1.1\n")
        )
        self.packages = "foo\tamd64\t0.9\tii \nbar\tamd64\t2.0\tii \n"
        self.assertEqual(
            self.main("compare", COMMIT_A)[:2], (1, "downgraded package foo:amd64 1.0 -> 0.9\n")
        )

    def test_the_same_host_compares_clean_twenty_times_running(self) -> None:
        self.assertEqual(self.main("record", COMMIT_A)[0], 0)
        for _ in range(20):
            self.assertEqual(self.main("compare", COMMIT_A), (0, "clean\n", ""))

    def test_a_second_record_of_a_commit_is_exit_two_and_replace_is_exit_zero(self) -> None:
        self.assertEqual(self.main("record", COMMIT_A)[0], 0)
        code, out, err = self.main("record", COMMIT_A)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("--replace", err)
        self.assertEqual(self.main("record", COMMIT_A, "--replace"), (0, "", ""))

    def test_pin_unpin_and_list_through_the_program(self) -> None:
        self.assertEqual(self.main("record", COMMIT_A)[0], 0)
        self.assertEqual(self.main("record", COMMIT_B)[0], 0)
        self.assertEqual(self.main("pin", COMMIT_A), (0, "", ""))
        self.assertEqual(self.main("list"), (0, f"{COMMIT_B}\n{COMMIT_A} pinned\n", ""))
        code, out, err = self.main("record", COMMIT_A, "--replace")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("pinned", err)
        self.assertEqual(self.main("unpin", COMMIT_A), (0, "", ""))
        self.assertEqual(self.main("list"), (0, f"{COMMIT_B}\n{COMMIT_A}\n", ""))
        self.assertEqual(self.main("pin", "c" * 40)[0], 2)
        self.assertEqual(self.main("unpin", "c" * 40)[0], 2)

    def test_a_record_with_no_declared_directory_is_exit_two_and_no_files_is_never_clean(
        self,
    ) -> None:
        (self.declarations / "test.dirs").unlink()
        code, out, err = self.main("record", COMMIT_A)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("--no-files", err)
        self.assertEqual(self.main("record", COMMIT_A, "--no-files"), (0, "", ""))
        code, out, _ = self.main("compare", COMMIT_A)
        self.assertEqual((code, out), (2, f"{hr.NOT_COMPARED}\n"))

    def test_a_declaration_file_with_a_bad_name_and_a_declared_directory_that_is_absent(
        self,
    ) -> None:
        self.declare("Bad.dirs", str(self.managed))
        code, out, err = self.main("record", COMMIT_A)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("Bad.dirs", err)
        (self.declarations / "Bad.dirs").unlink()
        self.declare("typo.dirs", str(self.root / "managd"))
        code, out, err = self.main("record", COMMIT_A)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("managd", err)

    def test_a_terminate_signal_while_the_arguments_are_read_is_exit_two_not_a_traceback(
        self,
    ) -> None:
        def terminated(*_args: object, **_kwargs: object) -> NoReturn:
            hr._terminated(15, None)  # noqa: SLF001

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(argparse.ArgumentParser, "parse_args", terminated):
            code = hr.main(["list"], config=self.config, out=out, err=err)
        self.assertEqual((code, out.getvalue()), (2, ""))
        self.assertIn("terminated", err.getvalue())

    def test_a_host_that_never_settles_is_exit_two_naming_the_unit(self) -> None:
        self.units = [block("up.service", active="activating")]
        self.config = hr.Config(**{**self.config.__dict__, "settle_seconds": 0.0})
        with mock.patch.object(hr, "_pause"):
            code, out, err = self.main("record", COMMIT_A)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("up.service", err)


if __name__ == "__main__":
    unittest.main()
