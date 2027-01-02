"""Unit tests for the root entry program. Real files, real links, real modes, in a temporary tree.

The tree stands in for "/": `Paths.anchor` is its root and `Paths.root_uid` is the test user, so the
same checks run on real links and modes without faking root. The enrolment program is replaced by a
fake runner that returns the exit code and receipt the test chooses.
"""

import contextlib
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import unittest
from collections.abc import Callable

import branchleft_enrol_tenant_backup_entry as entry

RECIPIENT = "age1" + "q" * 58
ID = "0123456789abcdef0123456789abcdef"


class FakeRunner:
    def __init__(self, respond: Callable[[list[str]], subprocess.CompletedProcess[str]]) -> None:
        self.calls: list[list[str]] = []
        self.respond = respond

    def __call__(self, args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(args))
        return self.respond(list(args))


def receipt(slug: str, status: str = "enrolled", dump: str | None = "drill:spares/x.dump") -> str:
    value = {"tenant": slug, "status": status, "recipient": RECIPIENT}
    if dump is not None and status == "enrolled":
        value["dump"] = dump
    return "enrol_tenant_backup: receipt " + json.dumps(value, sort_keys=True) + "\n"


def done(code: int, stdout: str = "") -> FakeRunner:
    return FakeRunner(lambda argv: subprocess.CompletedProcess(argv, code, stdout, ""))


class Tree(unittest.TestCase):
    """A temporary root holding the requests and results directories, and the release."""

    def setUp(self) -> None:
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="entry-"))
        self.addCleanup(self._cleanup)
        self.uid = os.getuid()
        self.paths = self.make_paths()
        self.make_tree()

    def _cleanup(self) -> None:
        import shutil

        shutil.rmtree(self.root, ignore_errors=True)

    def assert_nothing_ran(self, runner: FakeRunner) -> None:
        self.assertEqual(runner.calls, [])

    def p(self, *parts: str) -> str:
        return os.path.join(self.root, *parts)

    def make_paths(self) -> entry.Paths:
        return entry.Paths(
            base=self.p("var/lib/branchleft/backup-enrol"),
            requests=self.p("var/lib/branchleft/backup-enrol/requests"),
            results=self.p("var/lib/branchleft/backup-enrol/results"),
            identity_dir=self.p("etc/branchleft/restore-drill/identities"),
            tenants_file=self.p("etc/branchleft/backup-worker-tenants"),
            media_folders=self.p("etc/branchleft/backup-worker-media-folders"),
            script=self.p(
                "opt/branchleft/backup-worker/current/infra/provisioning/scripts/enrol_tenant_backup.py"
            ),
            python="/usr/bin/python3",
            anchor=self.root,
            root_uid=self.uid,
        )

    def mkdir(self, path: str, mode: int = 0o755) -> None:
        os.makedirs(path, exist_ok=True)
        os.chmod(path, mode)

    def make_tree(self) -> None:
        pa = self.paths
        self.mkdir(pa.base)
        self.mkdir(pa.requests, 0o700)
        self.mkdir(pa.results)
        self.mkdir(pa.identity_dir, 0o700)
        with open(pa.tenants_file, "w", encoding="utf-8") as handle:
            handle.write("legacy\n")
        release = self.p("opt/branchleft/backup-worker/releases/r1")
        self.mkdir(os.path.join(release, "infra/provisioning/scripts"))
        script = os.path.join(release, "infra/provisioning/scripts/enrol_tenant_backup.py")
        with open(script, "w", encoding="utf-8") as handle:
            handle.write("# fake enrolment program\n")
        os.chmod(script, 0o755)  # noqa: S103 - the program must be executable
        self.mkdir(self.p("opt/branchleft/backup-worker"))
        os.symlink(release, self.p("opt/branchleft/backup-worker/current"))

    def request(self, slug: str, request_id: str = ID, **extra: object) -> str:
        body = {"id": request_id, "slug": slug, **extra}
        path = os.path.join(self.paths.requests, f"{slug}.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(body))
        return path

    def run_process(self, runner: FakeRunner) -> int:
        return entry.process(
            self.paths,
            euid=self.uid,
            uid_of_controller=lambda: self.uid,
            runner=runner,
            clock=lambda: 0.0,
        )

    def result(self, slug: str) -> dict[str, object]:
        with open(os.path.join(self.paths.results, f"{slug}.json"), encoding="utf-8") as handle:
            data: dict[str, object] = json.load(handle)
        return data


def enrolling(
    slugs_seen: list[str] | None = None, on_call: Callable[[str], None] | None = None
) -> FakeRunner:
    """A runner that answers `enrolled` for whichever tenant it is asked about."""

    def respond(argv: list[str]) -> subprocess.CompletedProcess[str]:
        slug = argv[argv.index("--tenant") + 1]
        if slugs_seen is not None:
            slugs_seen.append(slug)
        if on_call is not None:
            on_call(slug)
        return subprocess.CompletedProcess(argv, 0, receipt(slug), "")

    return FakeRunner(respond)


class NothingIsLostOrStranded(Tree):
    """The faults the second review found: a request that arrives during a run, a cap that counted
    finished work, and a run cut short. Written first; red at 8c9537d0."""

    def test_a_request_that_arrives_during_a_run_is_taken_in_the_same_run(self) -> None:
        self.request("alpha")
        seen: list[str] = []

        def late(slug: str) -> None:
            if slug == "alpha":
                self.request("bravo", request_id="b" * 32)

        self.run_process(enrolling(seen, late))
        self.assertEqual(seen, ["alpha", "bravo"])
        self.assertEqual(self.result("bravo")["status"], "enrolled")

    def test_finished_requests_do_not_count_toward_the_cap(self) -> None:
        for i in range(entry.MAX_REQUESTS + 6):
            self.request(f"t{i:03d}")
            entry.write_result(
                self.paths,
                f"t{i:03d}",
                ID,
                entry.Outcome("enrolled", 0, recipient=RECIPIENT, dump="d:k"),
            )
        self.request("zlast", request_id="c" * 32)
        seen: list[str] = []
        self.run_process(enrolling(seen))
        self.assertEqual(seen, ["zlast"])

    def test_pending_requests_beyond_the_cap_are_taken_by_the_next_run_not_never(self) -> None:
        total = entry.MAX_REQUESTS + 5
        for i in range(total):
            self.request(f"t{i:03d}")
        seen: list[str] = []
        self.run_process(enrolling(seen))
        self.assertEqual(len(seen), entry.MAX_REQUESTS)
        self.run_process(enrolling(seen))
        self.assertEqual(sorted(seen), [f"t{i:03d}" for i in range(total)])

    def test_an_incomplete_request_is_tried_once_per_run_and_again_by_the_next(self) -> None:
        self.request("alpha")
        runner = done(5)
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 2)

    def test_a_request_replaced_by_a_new_id_after_incomplete_is_tried_again_in_the_run(
        self,
    ) -> None:
        self.request("alpha")
        calls: list[str] = []

        def respond(argv: list[str]) -> subprocess.CompletedProcess[str]:
            calls.append("x")
            if len(calls) == 1:
                self.request("alpha", request_id="d" * 32)  # the controller asked again
                return subprocess.CompletedProcess(argv, 5, "", "")
            return subprocess.CompletedProcess(argv, 0, receipt("alpha"), "")

        self.run_process(FakeRunner(respond))
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.result("alpha")["status"], "enrolled")

    def test_a_directory_with_more_names_than_the_scan_limit_is_not_read_whole(self) -> None:
        for i in range(entry.MAX_NAMES_SCANNED + 20):
            open(os.path.join(self.paths.requests, f"junk{i:05d}.txt"), "w").close()
        self.request("alpha")
        self.run_process(done(0, receipt("alpha")))  # must finish, whether or not alpha was reached


class AnEscrowedKeyNoOneBacksUpIsReported(Tree):
    """An identity on the host whose tenant is not in the tenants file gets no backup. It is the
    state a death between the key and the listing leaves, and the nightly run does not look (it runs
    as the backup account, which cannot open the key directory). Root's oneshot looks, and only
    reports: it never stops an enrolment and never removes anything."""

    def key(self, slug: str, age_s: float) -> None:
        path = os.path.join(self.paths.identity_dir, f"{slug}.key")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("AGE-SECRET-KEY-PLACEHOLDER\n")
        old = time.time() - age_s
        os.utime(path, (old, old))

    def test_a_listed_tenant_is_not_reported(self) -> None:
        self.key("legacy", 86400)
        self.assertEqual(self.run_process(done(0)), entry.EXIT_OK)

    def test_an_old_identity_with_no_listing_is_reported_by_a_failing_exit(self) -> None:
        self.key("orphan", 86400)
        self.assertEqual(self.run_process(done(0)), entry.EXIT_UNLISTED_ESCROW)

    def test_a_young_identity_is_an_enrolment_under_way_and_is_not_reported(self) -> None:
        self.key("orphan", 60)
        self.assertEqual(self.run_process(done(0)), entry.EXIT_OK)

    def test_the_report_never_stops_an_enrolment(self) -> None:
        self.key("orphan", 86400)
        self.request("alpha")
        runner = done(0, receipt("alpha"))
        self.assertEqual(self.run_process(runner), entry.EXIT_UNLISTED_ESCROW)
        self.assertEqual(self.result("alpha")["status"], "enrolled")

    def test_nothing_is_removed(self) -> None:
        self.key("orphan", 86400)
        self.run_process(done(0))
        self.assertTrue(os.path.exists(os.path.join(self.paths.identity_dir, "orphan.key")))

    def test_no_identity_directory_is_nothing_escrowed_and_passes(self) -> None:
        os.rmdir(self.paths.identity_dir)
        self.assertEqual(self.run_process(done(0)), entry.EXIT_OK)

    def test_an_unreadable_tenants_file_with_an_identity_present_fails_closed(self) -> None:
        # Red before the fix: the OSError used to return an empty list, so the run passed silently.
        self.key("orphan", 86400)
        os.unlink(self.paths.tenants_file)
        runner = done(0)
        with self.assertRaises(entry.FatalError):
            self.run_process(runner)
        self.assert_nothing_ran(runner)

    def test_an_unreadable_tenants_file_with_no_identity_present_passes(self) -> None:
        os.unlink(self.paths.tenants_file)
        self.assertEqual(self.run_process(done(0)), entry.EXIT_OK)


class AFifoDoesNotHoldTheRunUp(Tree):
    """A named pipe in the requests directory would block `open` for ever: the cap and the owner
    check come after it. The controller's account can make one."""

    def test_a_fifo_named_like_a_request_is_skipped_and_the_rest_is_taken(self) -> None:
        import signal

        os.mkfifo(os.path.join(self.paths.requests, "aaa.json"))
        self.request("bravo")
        runner = done(0, receipt("bravo"))

        def alarm(_signum: int, _frame: object) -> None:
            raise AssertionError("the run is blocked on the pipe")  # noqa: TRY003

        previous = signal.signal(signal.SIGALRM, alarm)
        signal.alarm(10)
        try:
            self.run_process(runner)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.result("bravo")["status"], "enrolled")


class ProgramRuns(Tree):
    def test_a_valid_request_runs_the_enrolment_and_records_an_enrolled_result(self) -> None:
        self.request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.assertEqual(self.run_process(runner), 0)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(
            self.result("demo-tenant"),
            {
                "code": 0,
                "dump": "drill:spares/x.dump",
                "id": ID,
                "recipient": RECIPIENT,
                "slug": "demo-tenant",
                "status": "enrolled",
            },
        )

    def test_the_result_file_is_root_readable_and_has_exact_keys(self) -> None:
        self.request("demo-tenant")
        self.run_process(done(0, receipt("demo-tenant")))
        path = os.path.join(self.paths.results, "demo-tenant.json")
        self.assertEqual(
            sorted(self.result("demo-tenant")),
            ["code", "dump", "id", "recipient", "slug", "status"],
        )
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o022, 0)

    def test_the_enrolment_is_asked_for_the_database_server_and_given_no_record(self) -> None:
        self.request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assertEqual(runner.calls[0][-1], "--from-database-server")
        self.assertNotIn("--controller-record", runner.calls[0])
        self.assertIn("--tenant", runner.calls[0])

    def test_a_receipt_without_the_tenant_is_incomplete_not_enrolled(self) -> None:
        self.request("demo-tenant")
        self.run_process(done(0, receipt("someone-else")))
        self.assertEqual(self.result("demo-tenant")["status"], "incomplete")

    def test_already_enrolled_is_not_done_and_no_dump_is_claimed(self) -> None:
        self.request("demo-tenant")
        self.run_process(done(0, receipt("demo-tenant", status="already-enrolled")))
        self.assertEqual(self.result("demo-tenant")["status"], "already-enrolled")
        self.assertNotIn("dump", self.result("demo-tenant"))

    def test_exit_five_is_incomplete_and_exit_three_is_refused(self) -> None:
        self.request("alpha")
        self.request("bravo")
        self.run_process(done(5))
        self.assertEqual(
            (self.result("alpha")["status"], self.result("alpha")["code"]), ("incomplete", 5)
        )
        self.run_process(done(3))
        self.assertEqual(
            (self.result("bravo")["status"], self.result("bravo")["code"]), ("refused", 3)
        )

    def test_a_timed_out_enrolment_is_incomplete(self) -> None:
        self.request("demo-tenant")

        def timeout(argv: list[str]) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(argv, 1)

        self.run_process(FakeRunner(timeout))
        self.assertEqual(self.result("demo-tenant")["status"], "incomplete")

    def test_a_terminal_result_for_the_same_id_is_not_run_again(self) -> None:
        self.request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)

    def test_an_incomplete_result_is_run_again(self) -> None:
        self.request("demo-tenant")
        self.run_process(done(5))
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.result("demo-tenant")["status"], "enrolled")


class HostileRequests(Tree):
    def test_a_request_that_is_a_link_is_skipped(self) -> None:
        target = self.p("elsewhere.json")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"id": ID, "slug": "demo-tenant"}))
        os.symlink(target, os.path.join(self.paths.requests, "demo-tenant.json"))
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assert_nothing_ran(runner)

    def test_an_oversized_request_is_skipped(self) -> None:
        path = os.path.join(self.paths.requests, "demo-tenant.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"id": ID, "slug": "demo-tenant", "pad": "x" * 600}))
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assert_nothing_ran(runner)

    def test_extra_keys_a_wrong_slug_and_a_bad_id_are_each_skipped(self) -> None:
        cases: list[tuple[str, str, dict[str, object]]] = [
            ("demo-tenant", ID, {"extra": 1}),
            ("demo-tenant", ID, {"slug": "other-tenant"}),
            ("demo-tenant", "NOT-AN-ID", {}),
        ]
        for slug, request_id, extra in cases:
            with self.subTest(extra=extra, id=request_id):
                for name in os.listdir(self.paths.requests):
                    os.unlink(os.path.join(self.paths.requests, name))
                body = {"id": request_id, "slug": slug, **extra}
                with open(
                    os.path.join(self.paths.requests, "demo-tenant.json"), "w", encoding="utf-8"
                ) as handle:
                    handle.write(json.dumps(body))
                runner = done(0, receipt("demo-tenant"))
                self.run_process(runner)
                self.assert_nothing_ran(runner)

    def test_a_file_name_of_the_wrong_shape_is_skipped(self) -> None:
        for name in ["Demo.json", "a--b-.json", "x.txt", "../evil.json"]:
            with self.subTest(name=name):
                path = os.path.join(self.paths.requests, name)
                if os.path.exists(path) or "/" in name:
                    continue
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(json.dumps({"id": ID, "slug": "demo-tenant"}))
                runner = done(0, receipt("demo-tenant"))
                self.run_process(runner)
                self.assert_nothing_ran(runner)
                os.unlink(path)

    def test_no_more_than_the_cap_are_read_in_one_run(self) -> None:
        for i in range(entry.MAX_REQUESTS + 6):
            self.request(f"t{i:03d}")
        runner = done(5)
        self.run_process(runner)
        self.assertEqual(len(runner.calls), entry.MAX_REQUESTS)

    def test_the_requests_directory_owned_by_someone_else_refuses_the_run(self) -> None:
        self.request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        other = self.uid + 1
        with self.assertRaises(entry.FatalError):
            entry.process(
                self.paths,
                euid=self.uid,
                uid_of_controller=lambda: other,
                runner=runner,
                clock=lambda: 0.0,
            )
        self.assert_nothing_ran(runner)

    def test_a_link_in_the_results_path_refuses_the_run(self) -> None:
        elsewhere = self.p("elsewhere")
        self.mkdir(elsewhere)
        os.rmdir(self.paths.results)
        os.symlink(elsewhere, self.paths.results)
        self.request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        with self.assertRaises(entry.FatalError):
            self.run_process(runner)
        self.assert_nothing_ran(runner)
        self.assertEqual(os.listdir(elsewhere), [])

    def test_a_link_in_the_base_path_refuses_the_run(self) -> None:
        real = self.p("real-base")
        self.mkdir(real)
        os.rename(self.paths.base, self.p("moved-base"))
        os.symlink(real, self.paths.base)
        runner = done(0)
        with self.assertRaises(entry.FatalError):
            self.run_process(runner)
        self.assert_nothing_ran(runner)


class ScriptResolution(Tree):
    def test_the_current_link_is_resolved_once_and_the_resolved_path_runs(self) -> None:
        self.request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        resolved = os.path.realpath(self.paths.script)
        self.assertEqual(runner.calls[0][1:2], ["-B"])
        self.assertEqual(runner.calls[0][2], resolved)
        self.assertNotIn(os.path.join("backup-worker", "current"), runner.calls[0][2])

    def test_a_release_directory_writable_by_others_refuses_the_run(self) -> None:
        release = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(self.paths.script))))
        )
        os.chmod(os.path.join(release, "infra"), 0o777)  # noqa: S103 - the directory under test is open
        self.request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        with self.assertRaises(entry.FatalError):
            self.run_process(runner)
        self.assert_nothing_ran(runner)

    def test_a_not_ready_run_stays_quiet_and_exits_zero(self) -> None:
        self.request("demo-tenant")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_process(done(5))
        self.assertEqual(code, 0)
        self.assertNotIn("ALERT", err.getvalue())


class ResultsAreWrittenAtomically(Tree):
    def test_a_stale_temporary_result_is_replaced(self) -> None:
        self.request("demo-tenant")
        stale = os.path.join(self.paths.results, ".demo-tenant.json.tmp")
        with open(stale, "w", encoding="utf-8") as handle:
            handle.write("stale")
        self.run_process(done(0, receipt("demo-tenant")))
        self.assertFalse(os.path.exists(stale))
        self.assertEqual(self.result("demo-tenant")["status"], "enrolled")


class EntryPoint(unittest.TestCase):
    def test_an_argument_is_refused_before_anything_is_read(self) -> None:
        self.assertEqual(entry.main(["demo-tenant"]), entry.EXIT_REFUSED)

    def test_a_receipt_must_carry_a_public_recipient_and_the_named_tenant(self) -> None:
        bad = (
            "enrol_tenant_backup: receipt "
            + json.dumps(
                {"tenant": "demo-tenant", "status": "enrolled", "recipient": "x", "dump": "d:k"}
            )
            + "\n"
        )
        self.assertIsNone(entry.parse_receipt(bad, "demo-tenant"))

    def test_the_exit_code_map_is_the_one_the_controller_expects(self) -> None:
        self.assertEqual(entry.map_exit(3, "", "x").status, "refused")
        self.assertEqual(entry.map_exit(4, "", "x").status, "refused")
        self.assertEqual(entry.map_exit(6, "", "x").status, "refused")
        self.assertEqual(entry.map_exit(None, "", "x").status, "incomplete")
        self.assertEqual(entry.map_exit(5, "", "x").status, "incomplete")
        self.assertEqual(
            entry.map_exit(7, "", "x").status, "incomplete"
        )  # a store not reachable: try again
        self.assertIsNone(entry.map_exit(0, "", "x").recipient)


class ChildPath(unittest.TestCase):
    def test_the_post_quantum_age_in_usr_local_bin_is_found_before_the_distro_one(self) -> None:
        # host_age_identity installs age 1.3.2 in /usr/local/bin; the distro's /usr/bin/age
        # cannot wrap to a post-quantum recipient. The enrolment's children must find the former
        # first.
        dirs = entry.CHILD_ENVIRONMENT["PATH"].split(":")
        self.assertIn("/usr/local/bin", dirs)
        self.assertLess(dirs.index("/usr/local/bin"), dirs.index("/usr/bin"))

    def test_the_child_environment_keeps_its_exact_path_and_locale(self) -> None:
        # Pins the value the reflow of CHILD_ENVIRONMENT must not change.
        self.assertEqual(
            dict(entry.CHILD_ENVIRONMENT),
            {"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"},
        )


BUCKET = "media-eu-1"
FOLDER = "demo-tenant-media-opaque"


class MediaFolders(Tree):
    """An optional bucket and folder on a request: recorded, once, in the folders file the media
    backup reads, and refused when they would change a tenant's line or claim another's folder."""

    def setUp(self) -> None:
        super().setUp()
        self.write_folders("")

    def write_folders(self, text: str) -> None:
        with open(self.paths.media_folders, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(self.paths.media_folders, 0o640)  # noqa: S103 - the media backup's own mode

    def read_folders(self) -> str:
        with open(self.paths.media_folders, encoding="utf-8") as handle:
            return handle.read()

    def media_request(self, slug: str, request_id: str = ID) -> None:
        self.request(slug, request_id, bucket=BUCKET, folder=FOLDER)

    def test_a_request_with_a_bucket_and_folder_records_the_line_and_runs_the_enrolment(
        self,
    ) -> None:
        self.media_request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.assertEqual(self.run_process(runner), 0)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.read_folders(), f"demo-tenant {BUCKET} {FOLDER}\n")
        self.assertEqual(self.result("demo-tenant")["status"], "enrolled")

    def test_the_same_media_asked_again_is_not_written_twice(self) -> None:
        self.media_request("demo-tenant")
        self.run_process(done(0, receipt("demo-tenant")))
        self.media_request("demo-tenant", request_id="e" * 32)
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.read_folders(), f"demo-tenant {BUCKET} {FOLDER}\n")

    def test_other_tenants_lines_and_comments_are_kept_and_the_line_is_added_last(self) -> None:
        self.write_folders(f"# the owner's note\nalpha other-bucket {'a' * 24}\n")
        self.media_request("demo-tenant")
        self.run_process(done(0, receipt("demo-tenant")))
        self.assertEqual(
            self.read_folders(),
            f"# the owner's note\nalpha other-bucket {'a' * 24}\ndemo-tenant {BUCKET} {FOLDER}\n",
        )

    def test_a_different_line_for_the_tenant_is_not_written_and_the_database_still_enrols(
        self,
    ) -> None:
        self.write_folders(f"demo-tenant other-bucket {FOLDER}\n")
        self.media_request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.read_folders(), f"demo-tenant other-bucket {FOLDER}\n")
        self.assertEqual(self.result("demo-tenant")["status"], "enrolled")

    def test_a_no_media_line_for_the_tenant_is_a_conflict_and_the_database_still_enrols(
        self,
    ) -> None:
        self.write_folders(f"demo-tenant {BUCKET} {FOLDER} no-media\n")
        self.media_request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.read_folders(), f"demo-tenant {BUCKET} {FOLDER} no-media\n")
        self.assertEqual(self.result("demo-tenant")["status"], "enrolled")

    def test_a_folder_claimed_by_another_tenant_is_not_written_and_the_database_still_enrols(
        self,
    ) -> None:
        self.write_folders(f"other-tenant {BUCKET} {FOLDER}\n")
        self.media_request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.read_folders(), f"other-tenant {BUCKET} {FOLDER}\n")
        self.assertEqual(self.result("demo-tenant")["status"], "enrolled")

    def test_a_missing_folders_file_still_runs_the_database_enrolment_and_is_incomplete(
        self,
    ) -> None:
        os.unlink(self.paths.media_folders)
        self.media_request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.result("demo-tenant")["status"], "incomplete")
        self.assertEqual(self.result("demo-tenant")["code"], entry.NO_STATUS_CODE)

    def test_a_malformed_folders_file_still_runs_the_database_enrolment_and_is_incomplete(
        self,
    ) -> None:
        self.write_folders("demo-tenant only-two\n")
        self.media_request("demo-tenant")
        runner = done(0, receipt("demo-tenant"))
        self.run_process(runner)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(self.read_folders(), "demo-tenant only-two\n")
        self.assertEqual(self.result("demo-tenant")["status"], "incomplete")

    def test_the_folders_file_keeps_its_mode_after_the_line_is_added(self) -> None:
        self.media_request("demo-tenant")
        self.run_process(done(0, receipt("demo-tenant")))
        self.assertEqual(stat.S_IMODE(os.stat(self.paths.media_folders).st_mode), 0o640)

    def test_a_half_pair_or_a_badly_shaped_pair_is_skipped_and_nothing_runs(self) -> None:
        cases: list[dict[str, object]] = [
            {"bucket": BUCKET},
            {"folder": FOLDER},
            {"bucket": "Media_EU", "folder": FOLDER},
            {"bucket": BUCKET, "folder": "short"},
            {"bucket": BUCKET, "folder": FOLDER + "/x"},
            {"bucket": f"{BUCKET} x", "folder": FOLDER},
            {"bucket": 1, "folder": FOLDER},
            {"bucket": BUCKET, "folder": FOLDER, "extra": 1},
        ]
        for extra in cases:
            with self.subTest(extra=extra):
                for name in os.listdir(self.paths.requests):
                    os.unlink(os.path.join(self.paths.requests, name))
                self.request("demo-tenant", **extra)
                runner = done(0, receipt("demo-tenant"))
                self.run_process(runner)
                self.assert_nothing_ran(runner)
                self.assertEqual(self.read_folders(), "")


class FoldersPath(unittest.TestCase):
    def test_the_folders_file_is_the_one_the_media_backup_role_reads(self) -> None:
        role_vars = os.path.join(
            os.path.dirname(__file__), "..", "..", "..", "media_backup", "vars", "main.yml"
        )
        with open(role_vars, encoding="utf-8") as handle:
            found = re.search(r"^media_backup_folders_file:\s*(\S+)\s*$", handle.read(), re.M)
        if found is None:
            self.fail("media_backup_folders_file is not set in the media backup role's vars")
        self.assertEqual(found.group(1), entry.MEDIA_FOLDERS_FILE)


if __name__ == "__main__":
    unittest.main()
