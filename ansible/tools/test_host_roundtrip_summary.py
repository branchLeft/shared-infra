# docs-lint-disable-next-line DL009 ruff rule codes, not ticket ids
# ruff: noqa: S101, D102
"""Tests for the round trip's job summary: it names what was left by name only, in plain words,
and never prints a value, a host name or an address. The leaking renderer is the sabotage."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from collections.abc import Mapping
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_canary as canary
import host_roundtrip_probe as probe
import host_roundtrip_summary as summary

SHA = "dc4ff14d1d5e9ad044b4ee65357904a5de049eda4b33af386d87ebc53aa5f24f"
ADDRESS = "10.20.1.10"
HOST = "micros1"
DROPIN = "/etc/systemd/system/x.service.d/10-planted.conf"
WANTS = "/etc/systemd/system/multi-user.target.wants/planted-leftover.service"
UNIT_STATE = "enabled-state=enabled load=loaded active=inactive/dead"
CONTROL = "file 0600 0:0 1 sha256=b"
OLDER, NEWER = "2fee7ad138170f798e3950485dc18262810dfe78", "8ad00d42" + "0" * 32


def leftover(extra: list[str] | None = None) -> dict[str, object]:
    return {
        "subject": "playbook-in-container",
        "host": HOST,
        "verdict": "leftover",
        "reason": "",
        "older": OLDER,
        "newer": NEWER,
        "captures_compared": 4,
        "roles_skipped": {"egress_nat": "needs a kernel switch"},
        "differences": [
            f"left behind: file:{DROPIN} = file 0644 0:0 32 sha256={SHA}",
            f"left behind: unit:planted-leftover.service = {UNIT_STATE}",
            f"left behind: file:{WANTS} = link 0:0 -> /etc/systemd/system/{ADDRESS}",
            f"missing after return: file:/etc/gone (control has file 0644 0:0 1 sha256={SHA})",
            f"differs: file:/etc/changed: returned file 0644 0:0 1 sha256=a / control {CONTROL}",
            *(extra or []),
        ],
    }


class RenderTest(unittest.TestCase):
    def test_a_leftover_is_named_by_path_and_unit_in_plain_words(self) -> None:
        text = summary.render(leftover())
        self.assertIn("Result: **leftover**", text)
        self.assertIn("Left behind by the newer release, and not removed by the return:", text)
        self.assertIn("- path `/etc/systemd/system/x.service.d/10-planted.conf`", text)
        self.assertIn("- systemd unit `planted-leftover.service`", text)
        self.assertIn("Removed by the return, though the control still has it:", text)
        self.assertIn("- path `/etc/gone`", text)
        self.assertIn("- path `/etc/changed`", text)
        self.assertIn("Complete captures compared: 4 of 4", text)
        self.assertIn("`egress_nat`", text)

    def check_no_value_host_or_address_is_printed(self, text: str) -> None:
        for forbidden in (
            SHA,
            ADDRESS,
            HOST,
            "sha256",
            "0644",
            "0:0",
            "enabled-state",
            "control file",
        ):
            if forbidden in text:
                self.fail(f"leaks: the summary prints {forbidden!r}")

    def test_no_value_host_name_or_address_is_printed(self) -> None:
        self.check_no_value_host_or_address_is_printed(summary.render(leftover()))

    def test_sabotage_a_summary_that_prints_the_raw_lines_is_red(self) -> None:
        def raw(result: Mapping[str, object]) -> str:
            return "\n".join(str(line) for line in result["differences"])  # type: ignore[attr-defined]

        with (
            mock.patch.object(summary, "render", raw),
            self.assertRaisesRegex(AssertionError, "leaks: the summary prints"),
        ):
            self.check_no_value_host_or_address_is_printed(summary.render(leftover()))

    def test_a_name_cannot_break_out_of_its_code_span_or_its_line(self) -> None:
        nasty = "left behind: file:/etc/a`b\n# heading @someone = x"
        text = summary.render(leftover([nasty]))
        self.assertNotIn("a`b", text)
        self.assertNotIn("\n# heading", text)
        self.assertIn("- path `/etc/a'b # heading @someone`", text)

    def test_a_line_it_cannot_read_is_not_echoed(self) -> None:
        text = summary.render(
            leftover(["something else entirely 10.9.9.9", "left behind: nokind:x = y"])
        )
        self.assertNotIn("10.9.9.9", text)
        self.assertGreaterEqual(text.count(summary.UNREADABLE), 2)

    def test_a_long_list_is_cut_and_says_how_many_more(self) -> None:
        many = [f"left behind: file:/srv/f{i} = file" for i in range(summary.MAX_NAMES + 7)]
        result = leftover(many)
        text = summary.render(result)
        total = len(result["differences"])  # type: ignore[arg-type]
        self.assertEqual(text.count("\n- "), summary.MAX_NAMES)
        self.assertIn(f"and {total - summary.MAX_NAMES} more", text)

    def test_not_proven_prints_only_the_first_line_of_its_reason(self) -> None:
        reason = f"older failed (rc=2):\nfatal: [{HOST}]: UNREACHABLE {ADDRESS}\nmore"
        result = {"verdict": "not proven", "reason": reason, "older": OLDER, "newer": NEWER}
        text = summary.render(result)
        self.assertIn("> older failed (rc=2):", text)
        self.check_no_value_host_or_address_is_printed(text)
        self.assertIn("Nothing was proven.", text)

    def test_a_clean_result_says_it_matched_the_control(self) -> None:
        clean = {"verdict": "clean", "older": OLDER, "newer": NEWER, "captures_compared": 4}
        text = summary.render(clean)
        self.assertIn("Result: **clean**", text)
        self.assertIn("matched the control on every captured name", text)

    def test_a_pair_that_changed_nothing_says_nothing_was_proven_and_not_that_it_matched(
        self,
    ) -> None:
        verdict = "clean (newer release changed nothing on this host)"
        result = {"verdict": verdict, "older": OLDER, "newer": NEWER, "captures_compared": 4}
        text = summary.render(result)
        self.assertIn(f"Result: **{verdict}**", text)
        self.assertIn("The pair changed nothing on this host, so nothing was proven tonight.", text)
        self.assertNotIn("matched", text)

    UNKNOWN: tuple[object, ...] = (
        "",
        "CLEAN",
        "clean!",
        "matched",
        "leftovers",
        "pass",
        5,
        None,
        ["clean"],
        {},
    )

    def check_an_unknown_verdict_is_not_understood_and_never_matched(self) -> None:
        for verdict in self.UNKNOWN:
            result = {"verdict": verdict, "older": OLDER, "newer": NEWER, "captures_compared": 4}
            text = summary.render(result)
            if "matched" in text or summary.NOT_UNDERSTOOD not in text:
                self.fail(f"fail-open: the verdict {verdict!r} did not read as not understood")
            if summary.understood(result):
                self.fail(f"fail-open: the verdict {verdict!r} counted as understood")
        self.assertIn(summary.NOT_UNDERSTOOD, summary.render({}))

    def test_an_unknown_verdict_is_not_understood_and_never_matched(self) -> None:
        # Sabotage target: let an unknown verdict fall through to the clean text and this goes red.
        self.check_an_unknown_verdict_is_not_understood_and_never_matched()

    def test_sabotage_a_renderer_that_reads_an_unknown_verdict_as_matched_is_red(self) -> None:
        real = summary.render

        def lenient(result: Mapping[str, object]) -> str:
            known = result.get("verdict") in summary.VERDICTS
            return real({**result, "verdict": result["verdict"] if known else "clean"})

        with (
            mock.patch.object(summary, "render", lenient),
            self.assertRaisesRegex(AssertionError, "fail-open: the verdict"),
        ):
            self.check_an_unknown_verdict_is_not_understood_and_never_matched()

    def test_an_unknown_verdict_does_not_echo_what_it_was(self) -> None:
        text = summary.render({"verdict": f"leak {SHA} {ADDRESS}", "older": OLDER})
        self.assertNotIn(SHA, text)
        self.assertNotIn(ADDRESS, text)


WITHHELD = "(value withheld)"
LAYER = "present, compared by name: 2 container, 1 image, 1 volume, 1 network, 0 compose"


def canaries(planted: int = 12, seen: int = 12, **more: object) -> dict[str, object]:
    return {"required": True, "planted": planted, "seen": seen, "blind": [], "notes": [], **more}


def docker_leftover(extra: list[str] | None = None) -> dict[str, object]:
    return {
        "host": HOST,
        "verdict": "leftover",
        "reason": "",
        "older": OLDER,
        "newer": NEWER,
        "captures_compared": 4,
        "docker_layer": LAYER,
        "canaries": canaries(),
        "differences": [
            f"left behind: container:web = {WITHHELD}",
            f"left behind: image:registry.example/app:1 = {WITHHELD}",
            f"missing after return: volume:data (control has {WITHHELD})",
            f"differs: network:appnet: returned {WITHHELD} / control {WITHHELD}; "
            "fields that differ: config, scope",
            f"left behind: compose:shop = {WITHHELD}",
            *(extra or []),
        ],
    }


class DockerRenderTest(unittest.TestCase):
    def test_each_docker_kind_is_named_in_plain_words_with_no_value(self) -> None:
        text = summary.render(docker_leftover())
        for line in (
            "- Docker container `web`",
            "- Docker image `registry.example/app:1`",
            "- Docker volume `data`",
            "- Docker network `appnet` (differs in: config, scope)",
            "- Docker compose project `shop`",
        ):
            self.assertIn(line, text)
        self.assertNotIn("withheld", text)
        self.assertNotIn("CAUTION", text)
        self.assertIn(f"Docker layer: {LAYER}", text)

    def test_the_docker_layer_state_name_is_known(self) -> None:
        line = (
            f"differs: docker:layer: returned {WITHHELD} / control {WITHHELD}; "
            "fields that differ: value"
        )
        text = summary.render(docker_leftover([line]))
        self.assertIn("- Docker layer `layer` (differs in: value)", text)
        self.assertNotIn("CAUTION", text)

    def test_a_kind_it_does_not_know_is_listed_and_says_so_in_red(self) -> None:
        lines = [f"left behind: cgroup:secret-name = {WITHHELD}", "something else entirely"]
        text = summary.render(docker_leftover(lines))
        self.assertIn("> [!CAUTION]", text)
        self.assertIn("2 of 7 entries are of a kind this summary does not know", text)
        self.assertEqual(text.count(f"- {summary.UNREADABLE}"), 2)
        self.assertNotIn("secret-name", text)
        self.assertNotIn("something else", text)

    def test_sabotage_a_summary_that_drops_an_unknown_kind_is_red(self) -> None:
        def check() -> None:
            text = summary.render(docker_leftover([f"left behind: cgroup:x = {WITHHELD}"]))
            if "CAUTION" not in text or summary.UNREADABLE not in text:
                self.fail("fail-open: an entry of an unknown kind was dropped")

        check()
        with (
            mock.patch.object(summary, "named", lambda line: ("differs", "", True)),
            self.assertRaisesRegex(AssertionError, "fail-open: an entry"),
        ):
            check()

    def test_a_docker_name_cannot_carry_a_value_into_the_summary(self) -> None:
        line = f"left behind: container:web = env=PASSWORD=hunter2 {ADDRESS}"
        text = summary.render(docker_leftover([line]))
        self.assertNotIn("hunter2", text)
        self.assertNotIn(ADDRESS, text)

    def test_field_names_are_only_ever_plain_words(self) -> None:
        start = f"differs: volume:v: returned {WITHHELD} / control {WITHHELD}"
        shown = summary.named(f"{start}; fields that differ: config, listing")[1]
        self.assertEqual(shown, "Docker volume `v` (differs in: config, listing)")
        # A word that is not a lower-case field name is dropped, so no value rides in on one.
        odd = summary.named(f"{start}; fields that differ: config, a b, secret_x")[1]
        self.assertEqual(odd, "Docker volume `v` (differs in: config, secret_x)")
        self.assertEqual(
            summary.named(f"{start}; fields that differ: 9, X")[1], "Docker volume `v`"
        )

    def test_an_unknown_docker_layer_text_is_not_echoed(self) -> None:
        result = {**docker_leftover(), "docker_layer": f"present at {ADDRESS}"}
        text = summary.render(result)
        self.assertIn("Docker layer: not understood", text)
        self.assertNotIn(ADDRESS, text)

    def test_a_leftover_that_lists_no_name_says_so_in_red(self) -> None:
        text = summary.render({**docker_leftover(), "differences": []})
        self.assertIn("> [!CAUTION]", text)
        self.assertIn("lists no name", text)


class ToolFormatTest(unittest.TestCase):
    """The summary reads what the tool itself writes: built with the tool's own result code."""

    def test_the_tools_own_docker_result_is_read_with_no_value(self) -> None:
        held = "config=deadbeefcafe image=sha256:feedface"
        result = rt.Result(
            "demo",
            OLDER,
            NEWER,
            captures_compared=4,
            docker_layer=LAYER,
            differences=[
                rt.Difference("container:web", held, None),
                rt.Difference("volume:data", None, held),
                rt.Difference("network:appnet", held, "config=other image=x"),
                rt.Difference("file:/etc/x", "file 0644 0:0 1 sha256=a", None),
            ],
        )
        self.assertEqual(result.verdict, "leftover")
        text = summary.render(json.loads(rt.result_json(result)))
        for line in (
            "- Docker container `web`",
            "- Docker volume `data`",
            "- Docker network `appnet` (differs in: config, image)",
            "- path `/etc/x`",
        ):
            self.assertIn(line, text)
        for value in ("deadbeefcafe", "feedface", "sha256"):
            self.assertNotIn(value, text)
        self.assertNotIn("CAUTION", text)

    def test_every_kind_the_tool_names_as_docker_is_a_kind_the_summary_knows(self) -> None:
        for prefix in probe.DOCKER_KINDS:
            with self.subTest(prefix):
                self.assertIn(prefix.rstrip(":"), summary.KINDS)

    def test_every_rule_kind_the_tool_accepts_is_a_kind_the_summary_knows(self) -> None:
        known = {*summary.KINDS, "file"}
        for prefix in rt.RULE_KINDS:
            with self.subTest(prefix):
                self.assertIn(prefix.rstrip(":/"), known)


class CanaryReasonTest(unittest.TestCase):
    REASON = "blind to a unit: hostrt-canary.service was planted and not named"

    def with_reason(self, verdict: str) -> dict[str, object]:
        blind = [{"boundary": "a unit", "name": "hostrt-canary.service"}]
        result = docker_leftover()
        return {
            **result,
            "verdict": verdict,
            "canaries": canaries(12, 11, blind=blind, reason=self.REASON),
        }

    def test_the_canary_reason_is_shown_beside_a_leftover(self) -> None:
        result = self.with_reason("leftover")
        self.assertTrue(summary.understood(result))
        text = summary.render(result)
        self.assertIn("Result: **leftover**", text)
        self.assertIn("Docker container `web`", text)
        self.assertIn(f"> {self.REASON}", text)
        self.assertIn("Canaries planted: 12, seen: 11.", text)

    def test_sabotage_a_summary_that_drops_the_canary_reason_is_red(self) -> None:
        def check() -> None:
            if f"> {self.REASON}" not in summary.render(self.with_reason("leftover")):
                self.fail("fail-open: the canary reason was not shown beside a leftover")

        check()
        with (
            mock.patch.object(summary, "canary_lines", lambda result: []),
            self.assertRaisesRegex(AssertionError, "fail-open: the canary reason"),
        ):
            check()

    def test_the_canary_reason_is_shown_on_a_not_proven_too_and_is_one_line_without_ticks(
        self,
    ) -> None:
        result = {**self.with_reason("not proven"), "reason": self.REASON}
        result["canaries"] = canaries(
            0, 0, reason="canary pass: it failed\n`line two` " + "x" * 600
        )
        text = summary.render(result)
        self.assertIn("> canary pass: it failed 'line two' xxx", text)
        self.assertNotIn("line two`", text)
        self.assertLess(max(len(line) for line in text.splitlines()), 500)

    def test_a_result_with_no_canary_reason_shows_no_reason_line(self) -> None:
        text = summary.render({**docker_leftover(), "canaries": canaries(reason="")})
        self.assertNotIn("Why the canaries", text)

    def test_the_tools_own_leftover_with_blind_canaries_is_read(self) -> None:
        outcome = canary.Outcome(canary.Canary("a unit", "hostrt-canary.service"), False)
        result = rt.Result(
            "demo",
            OLDER,
            NEWER,
            captures_compared=4,
            docker_layer=LAYER,
            differences=[rt.Difference("container:web", "config=a", None)],
            canary_required=True,
            canary_outcomes=[outcome],
        )
        self.assertEqual(result.verdict, "leftover")
        text = summary.render(json.loads(rt.result_json(result)))
        self.assertIn("Result: **leftover**", text)
        self.assertIn("blind to a unit: hostrt-canary.service was planted and not named", text)


class PairAndProofTest(unittest.TestCase):
    def result(self, verdict: str, **more: object) -> dict[str, object]:
        base: dict[str, object] = {
            "verdict": verdict,
            "older": OLDER,
            "newer": NEWER,
            "captures_compared": 4,
            "differences": [],
            "reason": "x" if verdict == "not proven" else "",
        }
        return {**base, **more}

    def test_every_verdict_names_the_pair_and_says_what_was_proved_that_night(self) -> None:
        expected = {
            "clean": "Proved that night: the return matched the control.",
            "leftover": "Proved that night: a leftover was found.",
            "not proven": "Proved that night: nothing.",
            summary.CLEAN_NOTHING_CHANGED: "Proved that night: nothing.",
        }
        pair = f"`{OLDER[:8]} -> {NEWER[:8]} -> {OLDER[:8]}`"
        for verdict, line in expected.items():
            with self.subTest(verdict):
                extra = (
                    {"differences": ["left behind: file:/etc/x = f"]}
                    if verdict == "leftover"
                    else {}
                )
                text = summary.render(self.result(verdict, **extra))
                self.assertIn(line, text)
                self.assertIn(pair, text)

    def test_a_pair_that_changed_nothing_says_so_for_that_pair(self) -> None:
        text = summary.render(self.result(summary.CLEAN_NOTHING_CHANGED))
        self.assertIn("nothing was proven tonight", text)
        self.assertIn("Proved that night: nothing.", text)

    def test_the_pair_the_workflow_chose_names_a_leg_whose_result_has_none(self) -> None:
        result = {"verdict": "not proven", "reason": "x"}
        text = summary.render(result, (NEWER, OLDER))
        self.assertIn(f"`{NEWER[:8]} -> {OLDER[:8]} -> {NEWER[:8]}`", text)

    def test_a_pair_that_is_not_commit_ids_is_not_echoed(self) -> None:
        text = summary.render(self.result("clean", older=f"x {ADDRESS}", newer="`y`"))
        self.assertIn("`not known`", text)
        self.assertNotIn(ADDRESS, text)

    def test_a_missing_result_still_names_the_pair_and_proves_nothing(self) -> None:
        text = summary.missing("no result file", (OLDER, NEWER))
        self.assertIn("Proved that night: nothing.", text)
        self.assertIn(f"`{OLDER[:8]} -> {NEWER[:8]} -> {OLDER[:8]}`", text)

    def test_a_result_not_understood_proves_nothing_and_names_the_pair(self) -> None:
        text = summary.render({"verdict": "matched", "older": OLDER, "newer": NEWER})
        self.assertIn("Proved that night: nothing.", text)
        self.assertIn(f"`{OLDER[:8]} -> {NEWER[:8]} -> {OLDER[:8]}`", text)

    def test_main_takes_the_pair_from_its_arguments_and_refuses_a_malformed_one(self) -> None:
        directory = Path(tempfile.mkdtemp())
        absent = str(directory / "absent.json")
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = summary.main([absent, "--older", OLDER, "--newer", NEWER])
        self.assertEqual(code, 1)
        self.assertIn(f"`{OLDER[:8]} -> {NEWER[:8]} -> {OLDER[:8]}`", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(summary.main([absent, "--older", "", "--newer", ""]), 1)
        self.assertIn("`not known`", out.getvalue())
        for bad in (
            [absent, "--older", "zz", "--newer", NEWER],
            [absent, "--older", OLDER],
            [absent, "--newer", NEWER, "--older", OLDER],
            [absent, "extra"],
        ):
            with self.subTest(bad), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(summary.main(bad), 2)


class CanaryRenderTest(unittest.TestCase):
    def clean_result(self, **more: object) -> dict[str, object]:
        base: dict[str, object] = {
            "verdict": "clean",
            "older": OLDER,
            "newer": NEWER,
            "captures_compared": 4,
            "differences": [],
            "docker_layer": LAYER,
            "canaries": canaries(),
        }
        return {**base, **more}

    def test_the_canary_counts_are_printed(self) -> None:
        text = summary.render(self.clean_result())
        self.assertIn("Canaries planted: 12, seen: 12.", text)
        self.assertIn("matched the control", text)

    def test_a_clean_with_a_canary_not_seen_is_not_understood(self) -> None:
        blind = [{"boundary": "a file in a compared tree", "name": "/etc/hostrt-canary-file"}]
        result = self.clean_result(canaries=canaries(12, 11, blind=blind))
        self.assertFalse(summary.understood(result))
        text = summary.render(result)
        self.assertIn(summary.NOT_UNDERSTOOD, text)
        self.assertNotIn("matched", text)

    def test_a_clean_that_lists_a_difference_is_not_understood(self) -> None:
        result = self.clean_result(differences=[f"left behind: container:web = {WITHHELD}"])
        self.assertFalse(summary.understood(result))
        self.assertNotIn("matched", summary.render(result))

    def test_a_not_proven_blind_to_a_boundary_names_it_in_plain_words(self) -> None:
        reason = "blind to a unit: hostrt-canary.service was planted and not named"
        blind = [{"boundary": "a unit", "name": "hostrt-canary.service"}]
        result = {
            **self.clean_result(canaries=canaries(12, 11, blind=blind)),
            "verdict": "not proven",
            "reason": reason,
        }
        text = summary.render(result)
        self.assertIn("The comparison was blind to a canary it was shown", text)
        self.assertIn("- a unit: `hostrt-canary.service`", text)
        self.assertIn("Canaries planted: 12, seen: 11.", text)
        self.assertTrue(summary.understood(result))

    def test_a_failed_canary_pass_is_said(self) -> None:
        result = {
            **self.clean_result(canaries=canaries(0, 0, failure="planting in x timed out")),
            "verdict": "not proven",
            "reason": "the canary pass failed: planting in x timed out",
        }
        text = summary.render(result)
        self.assertIn("The canary pass could not be done", text)
        self.assertIn("The canary pass failed", text)
        self.assertNotIn("timed out after", text.split("The first line")[0])

    def test_quiet_and_settle_reasons_are_plain(self) -> None:
        quiet = "hostrt-1 was not quiet after 60s: timer x.timer is armed"
        settle = "systemd in hostrt-1 had not settled in 120s"
        for reason, words in ((quiet, "did not go quiet"), (settle, "had not finished starting")):
            with self.subTest(reason):
                result = {"verdict": "not proven", "reason": reason, "older": OLDER}
                self.assertIn(words, summary.render(result))

    def test_a_moved_package_world_is_said_and_names_the_package(self) -> None:
        reason = "package world moved: containerd.io:amd64 2.4.2-4 (returned) / 2.4.3-1 (control)"
        result = {"verdict": "not proven", "reason": reason, "older": OLDER}
        text = summary.render(result)
        self.assertIn("The package repository changed between the two containers", text)
        self.assertIn("containerd.io:amd64 2.4.2-4 (returned) / 2.4.3-1 (control)", text)

    def test_a_result_with_no_canary_object_prints_none(self) -> None:
        text = summary.render(self.clean_result(canaries=None))
        self.assertNotIn("Canaries", text)

    def test_the_changed_nothing_case_says_nothing_was_proven_tonight(self) -> None:
        result = self.clean_result(verdict=summary.CLEAN_NOTHING_CHANGED)
        text = summary.render(result)
        self.assertIn("nothing was proven tonight", text)
        self.assertNotIn("matched", text)


class MainTest(unittest.TestCase):
    def run_main(self, argv: list[str]) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = summary.main(argv)
        return code, out.getvalue()

    def test_a_missing_or_unreadable_or_foreign_result_file_says_no_result_and_exits_nonzero(
        self,
    ) -> None:
        directory = Path(tempfile.mkdtemp())
        (directory / "bad.json").write_text("{not json", encoding="utf-8")
        (directory / "list.json").write_text("[]", encoding="utf-8")
        for name in ("absent.json", "bad.json", "list.json"):
            code, text = self.run_main([str(directory / name)])
            self.assertEqual(code, 1, name)
            self.assertIn("Result: **no result**", text, name)

    def test_a_result_file_is_rendered(self) -> None:
        path = Path(tempfile.mkdtemp()) / "result.json"
        path.write_text(json.dumps(leftover()), encoding="utf-8")
        code, text = self.run_main([str(path)])
        self.assertEqual(code, 0)
        self.assertIn("Result: **leftover**", text)

    def test_each_known_verdict_exits_zero_and_an_unknown_one_exits_nonzero(self) -> None:
        directory = Path(tempfile.mkdtemp())
        for index, verdict in enumerate((*summary.VERDICTS, "matched", "")):
            path = directory / f"{index}.json"
            path.write_text(json.dumps({"verdict": verdict, "older": OLDER}), encoding="utf-8")
            code, text = self.run_main([str(path)])
            known = verdict in summary.VERDICTS
            self.assertEqual(code, 0 if known else 1, repr(verdict))
            self.assertEqual(summary.NOT_UNDERSTOOD in text, not known, repr(verdict))

    def test_the_wrong_number_of_arguments_is_refused(self) -> None:
        code, _ = self.run_main([])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
