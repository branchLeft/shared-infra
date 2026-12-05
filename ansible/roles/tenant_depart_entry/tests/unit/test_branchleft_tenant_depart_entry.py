"""Unit tests for the app host's tenant departure entry point.

The host is a temporary directory and every program the entry point calls is a fake that keeps a
small state (what runs, which volumes exist) and records its arguments, so a refusal is proved by
what did not run and a removal by what the fake no longer holds. Each guard has a case beside it
that fails when the guard is broken. Placeholders only; no value here is a real name or secret.
"""

import dataclasses
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path

import branchleft_tenant_depart_entry as entry

SLUG = "example-tenant"
OTHER = "example-other"
HAND_MADE = "example-by-hand"
UID = 30007
PORT = 40008


def container_id(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


class FakeHost:
    """A host directory tree, and fake systemctl, docker and slot programs over a small state."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.paths = entry.Paths(
            etc_dir=str(root / "etc"),
            opt_dir=str(root / "opt"),
            entry_dir=str(root / "etc" / "tenant-entry"),
            claim_dir=str(root / "etc" / "tenant-uids"),
            slot_program="/fake/slot-program",
            systemctl="/fake/systemctl",
            docker="/fake/docker",
            root_uid=os.geteuid(),
        )
        self.calls: list[list[str]] = []
        # slug -> state
        self.active: dict[str, bool] = {}
        self.enabled: dict[str, bool] = {}
        self.containers: dict[str, str] = {}  # id -> slug
        self.networks: dict[str, tuple[str, str]] = {}  # id -> (name, slug)
        self.volumes: set[str] = set()
        self.fail_on: set[str] = set()
        self.refuse_slot_revoke = False
        for sub in ("etc/tenant-entry", "etc/tenant-uids", "etc/deploy-slots", "opt"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        os.chmod(root / "etc" / "tenant-entry", 0o700)
        # The onboarding entry point's lock, which both programs take; present as on a host that
        # has served a request, so a test of "nothing changed" does not see it appear.
        (root / "etc" / "tenant-entry" / ".lock").write_text("", encoding="utf-8")

    # --- a tenant, as the onboarding entry point leaves it ---

    def onboard(self, slug: str, *, uid: int = UID, port: int = PORT, running: bool = True) -> None:
        marker = Path(self.paths.entry_dir) / f"{slug}.json"
        marker.write_text(json.dumps({"uid": uid, "port": port}), encoding="utf-8")
        os.chmod(marker, 0o600)
        self.write_claim(slug, uid)
        self.write(Path(self.paths.etc_dir) / f"{slug}.env", "GHOST_EXAMPLE=PLACEHOLDER\n", 0o600)
        self.write(Path(self.paths.etc_dir) / f"{slug}.image.env", "IMAGE=EXAMPLE\n", 0o600)
        self.write(Path(self.paths.etc_dir) / "deploy-slots" / f"{slug}.pub", "EXAMPLE\n", 0o600)
        self.write(Path(self.paths.opt_dir) / slug / "compose.yml", "{}\n", 0o644)
        self.volumes |= set(entry.volume_names(slug))
        self.enabled[slug] = True
        self.active[slug] = running
        if running:
            self.containers[container_id(slug + "a")] = slug
            self.containers[container_id(slug + "b")] = slug
        self.networks[container_id(slug + "c")] = (f"{slug}_default", slug)

    def write_claim(self, slug: str, uid: int) -> None:
        self.write(Path(self.paths.claim_dir) / slug, f"slug={slug}\nuid={uid}\n", 0o600)

    @staticmethod
    def write(path: Path, text: str, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        os.chmod(path, mode)

    # --- the fake programs ---

    def runner(self, argv: Sequence[str]) -> entry.Outcome:
        self.calls.append(list(argv))
        program, args = argv[0], list(argv[1:])
        if program == self.paths.systemctl:
            return self.systemctl(args)
        if program == self.paths.docker:
            return self.docker(args)
        if program == self.paths.slot_program:
            return self.slot_program(args)
        raise AssertionError(f"the program ran something it should not: {argv}")

    def unit_slug(self, unit: str) -> str:
        match = re.fullmatch(r"branchleft-compose@([a-z0-9-]+)\.service", unit)
        if match is None:
            raise AssertionError(f"a unit the program should not name: {unit}")
        return match.group(1)

    def systemctl(self, args: list[str]) -> entry.Outcome:
        verb, slug = args[0], self.unit_slug(args[1])
        if verb in self.fail_on:
            return entry.Outcome(1, "", f"systemctl {verb} failed")
        if verb == "is-active":
            state = "active" if self.active.get(slug) else "inactive"
            return entry.Outcome(0 if state == "active" else 3, state + "\n", "")
        if verb == "is-enabled":
            state = "enabled" if self.enabled.get(slug) else "disabled"
            return entry.Outcome(0 if state == "enabled" else 1, state + "\n", "")
        if verb == "stop":
            self.active[slug] = False
            return entry.Outcome(0, "", "")
        if verb == "disable":
            self.enabled[slug] = False
            return entry.Outcome(0, "", "")
        raise AssertionError(f"a systemctl verb the program should not use: {verb}")

    def docker(self, args: list[str]) -> entry.Outcome:
        if args[0] == "ps":
            return self.docker_ps(args)
        if args[:2] == ["network", "ls"]:
            return self.docker_network_ls(args)
        if args[:2] == ["network", "rm"]:
            if "network-rm" in self.fail_on:
                return entry.Outcome(1, "", "network rm failed")
            for identifier in args[2:]:
                del self.networks[identifier]
            return entry.Outcome(0, "", "")
        if args[:2] == ["volume", "ls"]:
            wanted = re.fullmatch(r"name=\^(.+)\$", args[-1])
            if wanted is None:
                raise AssertionError(f"a volume filter the program should not use: {args}")
            hit = wanted.group(1) if wanted.group(1) in self.volumes else ""
            return entry.Outcome(0, hit + "\n" if hit else "", "")
        if args[:2] == ["volume", "rm"]:
            if "volume-rm" in self.fail_on:
                return entry.Outcome(1, "", "volume rm failed")
            if len(args) != 3:
                raise AssertionError(f"volume rm must name one volume: {args}")
            self.volumes.discard(args[2])
            return entry.Outcome(0, "", "")
        if args[0] == "rm":
            if "container-rm" in self.fail_on:
                return entry.Outcome(1, "", "rm failed")
            if args[1] != "--force":
                raise AssertionError(f"docker rm without --force: {args}")
            for identifier in args[2:]:
                del self.containers[identifier]
            return entry.Outcome(0, "", "")
        raise AssertionError(f"a docker call the program should not make: {args}")

    def labels_of(self, args: list[str]) -> dict[str, str]:
        filters = [args[i + 1] for i, value in enumerate(args) if value == "--filter"]
        labels: dict[str, str] = {}
        for item in filters:
            match = re.fullmatch(r"label=([^=]+)=(.*)", item)
            if match is None:
                raise AssertionError(f"a filter the program should not use: {item}")
            labels[match.group(1)] = match.group(2)
        return labels

    def docker_ps(self, args: list[str]) -> entry.Outcome:
        if {"--all", "--quiet", "--no-trunc"} - set(args):
            raise AssertionError(f"ps must list all, quietly, untruncated: {args}")
        labels = self.labels_of(args)
        project = labels[entry.COMPOSE_PROJECT_LABEL]
        workdir = labels.get(entry.COMPOSE_WORKDIR_LABEL)
        if workdir != os.path.join(self.paths.opt_dir, project):
            raise AssertionError(f"ps must also name the working directory: {labels}")
        ids = [i for i, slug in self.containers.items() if slug == project]
        return entry.Outcome(0, "".join(f"{i}\n" for i in ids), "")

    def docker_network_ls(self, args: list[str]) -> entry.Outcome:
        labels = self.labels_of(args)
        project = labels[entry.COMPOSE_PROJECT_LABEL]
        rows = [
            f"{identifier} {name}\n"
            for identifier, (name, slug) in self.networks.items()
            if slug == project
        ]
        return entry.Outcome(0, "".join(rows), "")

    def slot_program(self, args: list[str]) -> entry.Outcome:
        if args[0] != "--revoke" or len(args) != 2:
            raise AssertionError(f"the slot program must only be asked to revoke: {args}")
        if self.refuse_slot_revoke:
            return entry.Outcome(1, "", "no deploy slot")
        slot = Path(self.paths.etc_dir) / "deploy-slots" / f"{args[1]}.pub"
        if not slot.exists():
            return entry.Outcome(1, "", "no deploy slot")
        slot.unlink()
        return entry.Outcome(0, "", "")

    def program_calls(self, program: str) -> list[list[str]]:
        return [call for call in self.calls if call[0] == program]


class Result:
    def __init__(self, status: int, out: str, err: str, log: list[str]) -> None:
        self.status = status
        self.out = out
        self.err = err
        self.log = log


def request(host: FakeHost, text: str | None, *, root: bool = True) -> Result:
    out, err = io.StringIO(), io.StringIO()
    log: list[str] = []
    environ = {} if text is None else {"SSH_ORIGINAL_COMMAND": text}
    status = entry.main(
        [entry.SERVE_FLAG],
        environ,
        out,
        err,
        paths=host.paths,
        runner=host.runner,
        log=log.append,
        geteuid=lambda: host.paths.root_uid if root else host.paths.root_uid + 1,
    )
    return Result(status, out.getvalue(), err.getvalue(), log)


def fields(result: Result) -> dict[str, str]:
    return dict(line.split("=", 1) for line in result.out.splitlines())


class HostTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.host = FakeHost(Path(self.scratch.name))

    def tree(self) -> dict[str, str]:
        """Every file under the host directory and what it holds, to prove nothing changed."""
        found: dict[str, str] = {}
        for path in sorted(Path(self.scratch.name).rglob("*")):
            relative = str(path.relative_to(self.scratch.name))
            found[relative] = "dir" if path.is_dir() else path.read_text(encoding="utf-8")
        return found

    def state(self) -> object:
        return (
            self.tree(),
            dict(self.host.active),
            dict(self.host.enabled),
            dict(self.host.containers),
            dict(self.host.networks),
            set(self.host.volumes),
        )


class DepartTests(HostTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.onboard(SLUG)
        self.host.onboard(OTHER, uid=UID + 1, port=PORT + 4)

    def test_a_claimed_tenant_is_removed_and_each_step_is_reported(self) -> None:
        result = request(self.host, f"depart {SLUG}")
        self.assertEqual(result.status, entry.EXIT_DONE, result.err)
        self.assertEqual(
            fields(result),
            {
                "unit": "stopped+disabled",
                "containers-removed": "2",
                "networks-removed": "1",
                "slot": "removed",
                "volumes-removed": "3",
                "secrets": "removed",
                "pin": "removed",
                "stack": "removed",
                "uid-claim": "kept",
                "marker": "kept",
                "result": "removed",
            },
        )

    def test_nothing_of_the_tenant_is_left_but_the_claim_and_the_marker(self) -> None:
        request(self.host, f"depart {SLUG}")
        left = [path for path in self.tree() if SLUG in path]
        self.assertEqual(sorted(left), [f"etc/tenant-entry/{SLUG}.json", f"etc/tenant-uids/{SLUG}"])
        self.assertEqual(
            (self.host.active[SLUG], self.host.enabled[SLUG]),
            (False, False),
        )
        self.assertNotIn(SLUG, self.host.containers.values())
        self.assertFalse(set(entry.volume_names(SLUG)) & self.host.volumes)

    def test_the_uid_is_never_freed(self) -> None:
        before = (Path(self.host.paths.claim_dir) / SLUG).read_text(encoding="utf-8")
        request(self.host, f"depart {SLUG}")
        self.assertEqual(
            (Path(self.host.paths.claim_dir) / SLUG).read_text(encoding="utf-8"), before
        )
        self.assertTrue((Path(self.host.paths.entry_dir) / f"{SLUG}.json").is_file())

    def test_a_second_request_changes_nothing_and_says_so(self) -> None:
        request(self.host, f"depart {SLUG}")
        after_first = self.state()
        second = request(self.host, f"depart {SLUG}")
        self.assertEqual(second.status, entry.EXIT_DONE, second.err)
        self.assertEqual(self.state(), after_first)
        self.assertEqual(fields(second)["result"], "nothing-to-remove")
        self.assertEqual(fields(second)["unit"], "absent")
        self.assertEqual(fields(second)["volumes-removed"], "0")

    def test_the_second_request_acts_on_nothing(self) -> None:
        request(self.host, f"depart {SLUG}")
        self.host.calls.clear()
        request(self.host, f"depart {SLUG}")
        verbs = [call[1:3] for call in self.host.calls]
        for acting in (["stop", ""], ["disable", ""], ["rm", "--force"], ["volume", "rm"]):
            self.assertNotIn(acting[:2], [verb[:2] for verb in verbs], acting)
        self.assertEqual(self.host.program_calls(self.host.paths.slot_program), [])

    def test_another_tenant_on_the_same_host_reads_the_same_before_and_after(self) -> None:
        def other_view() -> object:
            others = {path: text for path, text in self.tree().items() if OTHER in path}
            return (
                others,
                self.host.active[OTHER],
                self.host.enabled[OTHER],
                sorted(i for i, slug in self.host.containers.items() if slug == OTHER),
                sorted(i for i, (_n, slug) in self.host.networks.items() if slug == OTHER),
                sorted(v for v in self.host.volumes if OTHER in v),
            )

        before = other_view()
        request(self.host, f"depart {SLUG}")
        request(self.host, f"depart {SLUG}")
        self.assertEqual(other_view(), before)
        self.assertEqual(fields(request(self.host, f"status {OTHER}"))["departed"], "no")

    def test_no_call_names_another_tenant(self) -> None:
        request(self.host, f"depart {SLUG}")
        for call in self.host.calls:
            self.assertNotIn(OTHER, " ".join(call), call)

    def test_a_tenant_whose_unit_is_already_down_is_not_stopped(self) -> None:
        self.host.active[SLUG] = False
        request(self.host, f"depart {SLUG}")
        self.assertEqual(
            [c for c in self.host.calls if c[:2] == [self.host.paths.systemctl, "stop"]], []
        )

    def test_a_unit_that_is_still_starting_is_stopped(self) -> None:
        for state in ("activating", "reloading", "deactivating"):
            with self.subTest(state=state):
                self.assertIn(state, entry.RUNNING_STATES)
        self.assertNotIn("inactive", entry.RUNNING_STATES)
        self.assertNotIn("failed", entry.RUNNING_STATES)

    def test_the_order_is_unit_containers_networks_slot_volumes_then_files(self) -> None:
        request(self.host, f"depart {SLUG}")
        acting = [
            call
            for call in self.host.calls
            if call[1:3] in (["stop", f"branchleft-compose@{SLUG}.service"],)
            or call[1] == "disable"
            or call[1:3] == ["rm", "--force"]
            or call[1:3] == ["network", "rm"]
            or call[1] == "--revoke"
            or call[1:3] == ["volume", "rm"]
        ]
        kinds = [
            "stop"
            if "stop" in call
            else "disable"
            if "disable" in call
            else "container"
            if call[1:3] == ["rm", "--force"]
            else "network"
            if call[1:3] == ["network", "rm"]
            else "slot"
            if "--revoke" in call
            else "volume"
            for call in acting
        ]
        self.assertEqual(
            kinds, ["stop", "disable", "container", "network", "slot", "volume", "volume", "volume"]
        )

    def test_containers_are_found_by_the_project_and_the_working_directory(self) -> None:
        request(self.host, f"depart {SLUG}")
        listing = next(c for c in self.host.calls if c[1] == "ps")
        self.assertIn(f"label={entry.COMPOSE_PROJECT_LABEL}={SLUG}", listing)
        self.assertIn(
            f"label={entry.COMPOSE_WORKDIR_LABEL}={self.host.paths.opt_dir}/{SLUG}", listing
        )

    def test_a_container_of_the_name_that_is_not_this_stacks_is_not_removed(self) -> None:
        # The fake answers by the project label only when the working directory matches too;
        # a container with the label but another working directory would not be listed. The
        # program must therefore send both filters, which the previous test pins. Here: the
        # ids removed are exactly the slug's.
        request(self.host, f"depart {SLUG}")
        removed = next(c for c in self.host.calls if c[1:3] == ["rm", "--force"])[3:]
        self.assertEqual(
            sorted(removed), sorted([container_id(SLUG + "a"), container_id(SLUG + "b")])
        )

    def test_only_networks_named_for_the_slug_are_removed(self) -> None:
        self.host.networks[container_id("9")] = ("not-the-slug_default", SLUG)
        result = request(self.host, f"depart {SLUG}")
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertIn("failed: networks", result.err)
        self.assertEqual([c for c in self.host.calls if c[1:3] == ["network", "rm"]], [])

    def test_the_volumes_removed_are_the_three_the_volume_program_made(self) -> None:
        self.host.volumes.add(f"ghost-{SLUG}-content-extra")
        self.host.volumes.add(f"ghost-{SLUG}")
        request(self.host, f"depart {SLUG}")
        removed = [c[3] for c in self.host.calls if c[1:3] == ["volume", "rm"]]
        self.assertEqual(
            removed, [f"ghost-{SLUG}-content", f"ghost-{SLUG}-adapters", f"ghost-{SLUG}-metrics"]
        )
        self.assertIn(f"ghost-{SLUG}-content-extra", self.host.volumes)

    def test_the_slot_is_revoked_through_the_slot_program_with_the_slug_only(self) -> None:
        request(self.host, f"depart {SLUG}")
        self.assertEqual(
            self.host.program_calls(self.host.paths.slot_program),
            [[self.host.paths.slot_program, "--revoke", SLUG]],
        )

    def test_the_log_has_the_verb_the_slug_and_the_result_and_no_payload(self) -> None:
        result = request(self.host, f"depart {SLUG}")
        self.assertEqual(result.log, [f"verb=depart slug={SLUG} result=done"])


class FailureTests(HostTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.onboard(SLUG)

    def assert_failed(self, result: Result, step: str) -> None:
        self.assertEqual(result.status, entry.EXIT_FAILED, result.err)
        self.assertTrue(result.err.startswith(f"failed: {step}\n"), result.err)
        self.assertEqual(result.out, "")

    def test_a_unit_that_will_not_stop_fails_the_step_and_touches_nothing_after_it(self) -> None:
        self.host.fail_on.add("stop")
        self.assert_failed(request(self.host, f"depart {SLUG}"), "unit")
        self.assertEqual(self.host.program_calls(self.host.paths.slot_program), [])
        self.assertTrue(self.host.volumes)
        self.assertTrue((Path(self.host.paths.etc_dir) / f"{SLUG}.env").exists())

    def test_containers_that_will_not_go_stop_the_run_before_the_volumes(self) -> None:
        self.host.fail_on.add("container-rm")
        self.assert_failed(request(self.host, f"depart {SLUG}"), "containers")
        self.assertTrue(self.host.volumes)

    def test_a_volume_that_will_not_go_stops_the_run_before_the_files(self) -> None:
        self.host.fail_on.add("volume-rm")
        self.assert_failed(request(self.host, f"depart {SLUG}"), "volumes")
        self.assertTrue((Path(self.host.paths.etc_dir) / f"{SLUG}.env").exists())
        self.assertTrue((Path(self.host.paths.opt_dir) / SLUG).exists())

    def test_a_slot_the_program_will_not_revoke_stops_the_run(self) -> None:
        self.host.refuse_slot_revoke = True
        self.assert_failed(request(self.host, f"depart {SLUG}"), "slot")
        self.assertTrue(self.host.volumes)

    def test_a_failed_run_is_finished_by_the_next_request(self) -> None:
        self.host.fail_on.add("volume-rm")
        request(self.host, f"depart {SLUG}")
        self.host.fail_on.clear()
        again = request(self.host, f"depart {SLUG}")
        self.assertEqual(again.status, entry.EXIT_DONE, again.err)
        self.assertEqual(fields(again)["volumes-removed"], "3")
        self.assertEqual(fields(again)["secrets"], "removed")
        self.assertEqual(fields(request(self.host, f"status {SLUG}"))["departed"], "yes")

    def test_a_program_that_is_missing_is_a_failed_step_named_for_it(self) -> None:
        def missing(_argv: Sequence[str]) -> entry.Outcome:
            entry.fail("program-missing")

        out, err = io.StringIO(), io.StringIO()
        status = entry.main(
            [entry.SERVE_FLAG],
            {"SSH_ORIGINAL_COMMAND": f"depart {SLUG}"},
            out,
            err,
            paths=self.host.paths,
            runner=missing,
            log=lambda _line: None,
            geteuid=lambda: self.host.paths.root_uid,
        )
        self.assertEqual(status, entry.EXIT_FAILED)
        self.assertEqual(err.getvalue(), "failed: program-missing\n")

    def test_a_failed_step_never_relays_the_program_output_it_got_back(self) -> None:
        self.host.fail_on.add("stop")
        result = request(self.host, f"depart {SLUG}")
        self.assertEqual(result.status, entry.EXIT_FAILED)
        self.assertNotIn("systemctl stop failed", result.err)
        self.assertNotIn("systemctl", result.err)


class RefusalTests(HostTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.onboard(SLUG)
        self.host.onboard(OTHER, uid=UID + 1, port=PORT + 4)

    def assert_refused(self, result: Result, reason: str) -> None:
        self.assertEqual(result.status, entry.EXIT_REFUSED, result.err)
        self.assertEqual(result.err, f"refused: {reason}\n")
        self.assertEqual(result.out, "")

    def test_a_tenant_set_up_by_hand_is_refused_and_nothing_is_touched(self) -> None:
        # Files exist, no marker: as a tenant made by hand, or tenant zero, is on the host.
        self.host.write(Path(self.host.paths.etc_dir) / f"{HAND_MADE}.env", "X=Y\n", 0o600)
        self.host.write(Path(self.host.paths.opt_dir) / HAND_MADE / "compose.yml", "{}\n", 0o644)
        self.host.volumes |= set(entry.volume_names(HAND_MADE))
        self.host.enabled[HAND_MADE] = True
        self.host.active[HAND_MADE] = True
        before = self.state()
        self.host.calls.clear()
        self.assert_refused(request(self.host, f"depart {HAND_MADE}"), "not-claimed-here")
        self.assertEqual(self.state(), before)
        self.assertEqual(self.host.calls, [])

    def test_a_slug_that_exists_nowhere_is_refused(self) -> None:
        self.assert_refused(request(self.host, "depart example-nothing"), "not-claimed-here")
        self.assertEqual(self.host.calls, [])

    def test_a_stack_that_is_not_a_tenant_s_is_refused_whatever_it_is_called(self) -> None:
        for name in ("edge", "monitoring", "control-plane", "website"):
            with self.subTest(name=name):
                self.assert_refused(request(self.host, f"depart {name}"), "not-claimed-here")
        self.assertEqual(self.host.calls, [])

    def test_status_of_an_unclaimed_slug_says_only_that(self) -> None:
        result = request(self.host, f"status {HAND_MADE}")
        self.assertEqual(result.status, entry.EXIT_DONE)
        self.assertEqual(result.out, "claimed-here=no\n")
        self.assertEqual(self.host.calls, [])

    def test_a_marker_that_is_loose_a_link_or_unreadable_stops_every_verb(self) -> None:
        marker = Path(self.host.paths.entry_dir) / f"{SLUG}.json"
        for verb in ("depart", "status"):
            with self.subTest(case="loose", verb=verb):
                os.chmod(marker, 0o644)
                self.assert_refused(request(self.host, f"{verb} {SLUG}"), "register-unsafe")
                os.chmod(marker, 0o600)
        marker.write_text("not json", encoding="utf-8")
        os.chmod(marker, 0o600)
        self.assert_refused(request(self.host, f"depart {SLUG}"), "register-unsafe")
        marker.unlink()
        target = Path(self.scratch.name) / "elsewhere"
        target.write_text(json.dumps({"uid": 1, "port": 2}), encoding="utf-8")
        os.chmod(target, 0o600)
        marker.symlink_to(target)
        self.assert_refused(request(self.host, f"depart {SLUG}"), "register-unsafe")
        self.assertTrue(target.exists())

    def test_a_marker_without_a_uid_and_a_port_is_refused(self) -> None:
        marker = Path(self.host.paths.entry_dir) / f"{SLUG}.json"
        for text in ('{"uid": 1}', '{"port": 1}', '{"uid": "1", "port": 2}', "[]", "7"):
            with self.subTest(text=text):
                marker.write_text(text, encoding="utf-8")
                os.chmod(marker, 0o600)
                self.assert_refused(request(self.host, f"depart {SLUG}"), "register-unsafe")

    def test_a_register_directory_that_is_loose_or_a_link_stops_every_verb(self) -> None:
        register = Path(self.host.paths.entry_dir)
        os.chmod(register, 0o755)
        self.assert_refused(request(self.host, f"depart {SLUG}"), "register-unsafe")
        os.chmod(register, 0o700)
        moved = register.with_name("moved")
        register.rename(moved)
        register.symlink_to(moved)
        self.assert_refused(request(self.host, f"depart {SLUG}"), "register-unsafe")

    def test_a_register_that_is_not_there_stops_every_verb(self) -> None:
        shutil.rmtree(self.host.paths.entry_dir)
        self.assert_refused(request(self.host, f"depart {SLUG}"), "register-unsafe")

    def test_an_opt_directory_that_is_a_link_is_refused_and_nothing_is_removed_through_it(
        self,
    ) -> None:
        opt = Path(self.host.paths.opt_dir)
        real = opt.with_name("real-opt")
        opt.rename(real)
        opt.symlink_to(real)
        self.assert_refused(request(self.host, f"depart {SLUG}"), "path-outside-slot")
        self.assertTrue((real / SLUG / "compose.yml").exists())
        self.assertEqual(self.host.calls, [])

    def test_a_stack_directory_that_is_a_link_is_refused_and_its_target_is_kept(self) -> None:
        stack = Path(self.host.paths.opt_dir) / SLUG
        shutil.rmtree(stack)
        elsewhere = Path(self.scratch.name) / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "keep").write_text("keep", encoding="utf-8")
        stack.symlink_to(elsewhere)
        self.assert_refused(request(self.host, f"depart {SLUG}"), "path-outside-slot")
        self.assertEqual((elsewhere / "keep").read_text(encoding="utf-8"), "keep")

    def test_a_stack_directory_that_is_not_root_s_is_refused_and_kept(self) -> None:
        other = dataclasses.replace(self.host.paths, root_uid=os.geteuid() + 12345)
        with self.assertRaises(entry.RefusedError):
            entry.remove_stack_directory(entry.Host(other, self.host.runner), SLUG)
        self.assertTrue((Path(self.host.paths.opt_dir) / SLUG / "compose.yml").exists())

    def test_a_directory_where_a_secrets_file_should_be_is_refused_and_left(self) -> None:
        env = Path(self.host.paths.etc_dir) / f"{SLUG}.env"
        env.unlink()
        env.mkdir()
        (env / "keep").write_text("keep", encoding="utf-8")
        self.assert_refused(request(self.host, f"depart {SLUG}"), "path-unexpected")
        self.assertEqual((env / "keep").read_text(encoding="utf-8"), "keep")

    def test_a_link_where_a_pin_should_be_is_removed_and_its_target_is_kept(self) -> None:
        pin = Path(self.host.paths.etc_dir) / f"{SLUG}.image.env"
        pin.unlink()
        target = Path(self.scratch.name) / "target"
        target.write_text("keep", encoding="utf-8")
        pin.symlink_to(target)
        self.assertEqual(request(self.host, f"depart {SLUG}").status, entry.EXIT_DONE)
        self.assertFalse(pin.is_symlink())
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_a_request_made_while_another_runs_is_busy_and_does_nothing(self) -> None:
        lock = os.open(
            os.path.join(self.host.paths.entry_dir, ".lock"), os.O_RDWR | os.O_CREAT, 0o600
        )
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = self.state()
            result = request(self.host, f"depart {SLUG}")
        finally:
            os.close(lock)
        self.assertEqual(result.status, entry.EXIT_BUSY)
        self.assertEqual(result.err, "busy\n")
        self.assertEqual(self.host.calls, [])
        self.assertEqual(
            self.state(),
            before,
        )


HOSTILE = [
    "",
    " ",
    "/bin/sh",
    "sh",
    "id",
    "depart",
    "depart ",
    "status",
    "depart  example-tenant",
    "depart example-tenant ",
    " depart example-tenant",
    "depart\texample-tenant",
    "depart example-tenant extra",
    "depart example-tenant; id",
    "depart example-tenant && id",
    "depart example-tenant | id",
    "depart $(id)",
    "depart `id`",
    "depart example-tenant\nid",
    "depart example-tenant\n",
    "depart example-tenant\x00",
    "depart ../example-tenant",
    "depart example/tenant",
    "depart example_tenant",
    "depart Example-tenant",
    "depart EXAMPLE",
    "depart -example",
    "depart example-",
    "depart 1example",
    "depart " + "a" * 27,
    "depart ａ",
    "depart é",
    "DEPART example-tenant",
    "x" * 5000,
]

OTHER_VERBS = [
    "claim",
    "secrets",
    "stack",
    "restack",
    "enable",
    "key",
    "owner",
    "start",
    "stop",
    "restart",
    "remove",
    "delete",
    "erase",
    "destroy",
    "revoke",
    "list",
    "shell",
    "exec",
]


class HostileRequestTests(HostTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.onboard(SLUG)

    def test_a_request_that_is_not_the_two_shapes_is_refused_before_anything_runs(self) -> None:
        before = self.state()
        for text in [None, *HOSTILE]:
            with self.subTest(request=(text or "")[:40]):
                result = request(self.host, text)
                self.assertEqual(result.status, entry.EXIT_REFUSED)
                self.assertRegex(result.err, r"\Arefused: (request-shape|slug-shape)\n\Z")
                self.assertEqual(result.out, "")
        self.assertEqual(self.host.calls, [])
        self.assertEqual(self.state(), before)

    def test_every_verb_but_the_two_is_refused_by_name_and_runs_nothing(self) -> None:
        before = self.state()
        for verb in OTHER_VERBS:
            with self.subTest(verb=verb):
                result = request(self.host, f"{verb} {SLUG}")
                self.assertEqual(result.status, entry.EXIT_REFUSED)
                self.assertEqual(result.err, "refused: unknown-verb\n")
        self.assertEqual(self.host.calls, [])
        self.assertEqual(self.state(), before)

    def test_the_verbs_are_exactly_depart_and_status(self) -> None:
        self.assertEqual(entry.VERBS, frozenset({"depart", "status"}))

    def test_a_refusal_never_repeats_the_request(self) -> None:
        marker = "EXAMPLE_REQUEST_CANARY"
        for text in (f"{marker} {SLUG}", f"depart {marker}", marker):
            with self.subTest(text=text):
                result = request(self.host, text)
                self.assertNotIn(marker, result.err + result.out + "\n".join(result.log))
                self.assertNotIn(marker.lower(), result.err + result.out)

    def test_the_slug_rule_is_the_onboarding_entry_points_own(self) -> None:
        onboarding = (
            Path(__file__).resolve().parents[3]
            / "tenant_entry"
            / "files"
            / "branchleft_tenant_entry.py"
        ).read_text(encoding="utf-8")
        for name in ("REQUEST_PATTERN", "SLUG_PATTERN"):
            pattern = re.search(rf'^{name}: Final = re\.compile\((r".*")\)$', onboarding, re.M)
            self.assertIsNotNone(pattern, name)
            assert pattern is not None  # noqa: S101  # narrows the type for the checker
            self.assertIn(pattern.group(1), (Path(entry.__file__).read_text(encoding="utf-8")))

    def test_any_argument_but_the_serve_flag_is_a_usage_error(self) -> None:
        for argv in ([], ["--from-ssh", "extra"], ["--other"], ["depart", SLUG], ["--from-ssh=1"]):
            with self.subTest(argv=argv):
                err = io.StringIO()
                status = entry.main(
                    argv,
                    {"SSH_ORIGINAL_COMMAND": f"depart {SLUG}"},
                    io.StringIO(),
                    err,
                    paths=self.host.paths,
                    runner=self.host.runner,
                    log=lambda _line: None,
                    geteuid=lambda: self.host.paths.root_uid,
                )
                self.assertEqual(status, entry.EXIT_USAGE)
        self.assertEqual(self.host.calls, [])

    def test_a_caller_that_is_not_root_is_refused(self) -> None:
        result = request(self.host, f"depart {SLUG}", root=False)
        self.assertEqual((result.status, result.err), (entry.EXIT_REFUSED, "refused: not-root\n"))
        self.assertEqual(self.host.calls, [])

    def test_no_verb_reads_standard_input(self) -> None:
        source = Path(entry.__file__).read_text(encoding="utf-8")
        self.assertNotIn("sys.stdin", source)
        self.assertIn("stdin=subprocess.DEVNULL", source)

    def test_the_program_runs_nothing_through_a_shell(self) -> None:
        source = Path(entry.__file__).read_text(encoding="utf-8")
        self.assertNotIn("shell=True", source)
        self.assertNotIn("os.system", source)
        self.assertNotIn("Popen", source)


class StatusTests(HostTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.host.onboard(SLUG)

    def test_a_tenant_in_place_reads_what_is_there_and_not_departed(self) -> None:
        result = request(self.host, f"status {SLUG}")
        self.assertEqual(result.status, entry.EXIT_DONE)
        self.assertEqual(
            fields(result),
            {
                "claimed-here": "yes",
                "unit-active": "yes",
                "unit-enabled": "yes",
                "containers": "2",
                "networks": "1",
                "slot": "yes",
                "volumes": "3",
                "secrets": "yes",
                "pin": "yes",
                "stack": "yes",
                "uid-claim": "yes",
                "departed": "no",
            },
        )

    def test_a_departed_tenant_reads_departed_with_the_claim_still_there(self) -> None:
        request(self.host, f"depart {SLUG}")
        read = fields(request(self.host, f"status {SLUG}"))
        self.assertEqual(read["departed"], "yes")
        self.assertEqual(read["uid-claim"], "yes")
        self.assertEqual(read["volumes"], "0")

    def test_status_changes_nothing_and_acts_on_nothing(self) -> None:
        before = self.state()
        request(self.host, f"status {SLUG}")
        self.assertEqual(self.state(), before)
        acting = [
            call
            for call in self.host.calls
            if call[1] in ("stop", "disable", "rm", "--revoke")
            or call[1:3] in (["network", "rm"], ["volume", "rm"])
        ]
        self.assertEqual(acting, [])

    def test_one_thing_left_is_not_departed(self) -> None:
        request(self.host, f"depart {SLUG}")
        etc, opt = Path(self.host.paths.etc_dir), Path(self.host.paths.opt_dir)

        def leave_unit() -> None:
            self.host.enabled[SLUG] = True

        def leave_volume() -> None:
            self.host.volumes.add(f"ghost-{SLUG}-metrics")

        def leave_secrets() -> None:
            (etc / f"{SLUG}.env").write_text("x", encoding="utf-8")

        def leave_stack() -> None:
            (opt / SLUG).mkdir()

        leftovers: dict[str, Callable[[], None]] = {
            "unit": leave_unit,
            "volume": leave_volume,
            "secrets": leave_secrets,
            "stack": leave_stack,
        }
        for name, leave in leftovers.items():
            with self.subTest(left=name):
                leave()
                self.assertEqual(fields(request(self.host, f"status {SLUG}"))["departed"], "no")
                request(self.host, f"depart {SLUG}")
                self.assertEqual(fields(request(self.host, f"status {SLUG}"))["departed"], "yes")


if __name__ == "__main__":
    unittest.main()
