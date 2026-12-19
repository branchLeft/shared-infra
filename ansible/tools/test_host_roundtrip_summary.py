# docs-lint-disable-next-line DL009 ruff rule codes, not ticket ids
# ruff: noqa: S101, D102
"""Tests for the round trip's job summary: it names what was left by name only, in plain words,
and never prints a value, a host name or an address. The leaking renderer is the sabotage."""

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
from collections.abc import Mapping
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import host_roundtrip as rt
import host_roundtrip_canary as canary
import host_roundtrip_guard as guard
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

    def test_not_proven_prints_every_line_of_its_reason_with_no_address_or_host(self) -> None:
        reason = f"older failed (rc=2):\nfatal: [{HOST}]: UNREACHABLE {ADDRESS}\nlast line"
        result = {"verdict": "not proven", "reason": reason, "older": OLDER, "newer": NEWER}
        result["host"] = HOST
        text = summary.render(result)
        self.assertIn("older failed (rc=2):", text)
        self.assertIn("fatal: [[host]]: UNREACHABLE [address]", text)
        self.assertIn("last line", text)
        self.check_no_value_host_or_address_is_printed(text)
        self.assertIn("Nothing was proven.", text)

    def test_a_key_or_digest_in_a_reason_line_is_hidden_but_an_identifier_is_not(self) -> None:
        key = "AAAAC3NzaC1lZDI1NTE5AAAAIHxkYCNIEe+xhVqqXaewtqQI29pGy6rHp3bmOOIuo8ul"
        reason = (
            f"the committed line is not its own key; the host's key is {HOST} ssh-ed25519 {key}\n"
            f"digest {SHA}\n"
            "host_look_hostkey_committed[0] == host_look_host_name_and_a_very_long_identifier"
        )
        text = summary.render({"verdict": "not proven", "reason": reason, "host": HOST})
        self.assertNotIn(key, text)
        self.assertNotIn(SHA, text)
        self.assertIn("ssh-ed25519 [long value]", text)
        self.assertIn("host_look_hostkey_committed[0] == host_look_host_name_and_a_very_long", text)

    def test_a_long_reason_is_cut_and_says_how_many_lines_more(self) -> None:
        reason = "\n".join(f"line {number}" for number in range(100))
        text = summary.render({"verdict": "not proven", "reason": reason})
        self.assertIn("line 39", text)
        self.assertNotIn("line 40", text)
        self.assertIn("and 60 more lines (the job log has them)", text)

    def test_a_clean_result_never_says_matched(self) -> None:
        clean = {"verdict": "clean", "older": OLDER, "newer": NEWER, "captures_compared": 4}
        text = summary.render(clean)
        self.assertIn("Result: **clean**", text)
        self.assertIn("no difference from the control in what this capture reads", text)
        self.assertNotIn("matched", text)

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
            "clean": (
                "Proved that night: the return left no difference from the control "
                "in what was captured."
            ),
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
        self.assertIn("no difference from the control", text)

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
        self.assertNotIn("timed out after", text.split("The reason")[0])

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


def schema_two(verdict: str, **more: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema": 2,
        "host": HOST,
        "verdict": verdict,
        "reason": "",
        "failure_class": "none",
        "infrastructure": "",
        "resources": {"floor_mib": 4096, "lowest_disk_free_mib": 9000, "samples": []},
        "image_pull": {"seconds": 12.5, "size_bytes": 1, "was_present": False},
        "older": OLDER,
        "newer": NEWER,
        "captures_compared": 4,
        "differences": [],
        "docker_layer": "not read",
        "canaries": canaries(),
    }
    return {**base, **more}


class SchemaTwoTest(unittest.TestCase):
    def not_proven(self, **more: object) -> dict[str, object]:
        return schema_two("not proven", reason="disk: free 100 MiB, floor 4096 MiB", **more)

    def test_each_infrastructure_kind_is_said_in_plain_words_with_the_rule(self) -> None:
        for kind, words in summary.KIND_WORDS.items():
            with self.subTest(kind):
                result = self.not_proven(failure_class="infrastructure", infrastructure=kind)
                text = summary.render(result)
                self.assertIn("Failure class: **infrastructure**", text)
                self.assertIn(f"Kind of trouble: **{kind}** ({words})", text)
                self.assertIn("The run is red; nothing is excused.", text)

    def test_the_kinds_are_the_ones_the_tool_names(self) -> None:
        self.assertEqual(set(summary.KIND_WORDS), set(guard.KINDS))
        self.assertEqual(summary.CLASS_NONE, guard.CLASS_NONE)
        self.assertEqual(
            set(summary.CLASS_WORDS),
            {guard.CLASS_LEFTOVER, guard.CLASS_NOT_PROVEN, guard.CLASS_INFRASTRUCTURE},
        )
        self.assertEqual(guard.SCHEMA, 2)

    def test_a_class_with_no_kind_or_a_new_kind_is_still_shown(self) -> None:
        text = summary.render(self.not_proven(failure_class="infrastructure", infrastructure=""))
        self.assertIn("Kind of trouble: not given", text)
        text = summary.render(
            self.not_proven(failure_class="infrastructure", infrastructure="a new `kind`")
        )
        self.assertIn("Kind of trouble: **a new 'kind'** (a kind this summary does not know", text)

    def test_a_not_proven_and_a_leftover_class_are_labelled_with_the_rule(self) -> None:
        text = summary.render(self.not_proven(failure_class="not proven"))
        self.assertIn("Failure class: **not proven**", text)
        self.assertIn("nothing is excused", text)
        left = schema_two(
            "leftover",
            failure_class="leftover",
            differences=["left behind: file:/etc/x = f"],
        )
        text = summary.render(left)
        self.assertIn("Failure class: **leftover**", text)
        self.assertIn("nothing is excused", text)

    def test_an_unknown_future_class_is_shown_as_written_never_dropped(self) -> None:
        for verdict in ("not proven", "leftover"):
            with self.subTest(verdict):
                extra = (
                    {"differences": ["left behind: file:/etc/x = f"]}
                    if verdict == "leftover"
                    else {}
                )
                text = summary.render(schema_two(verdict, failure_class="flaky `thing`", **extra))
                self.assertIn("Failure class: **flaky 'thing'**", text)
                self.assertIn("a class this summary does not know, shown as written", text)
                self.assertIn("nothing is excused", text)

    def test_sabotage_a_summary_that_drops_the_class_is_red(self) -> None:
        def check() -> None:
            text = summary.render(
                self.not_proven(failure_class="infrastructure", infrastructure="disk")
            )
            if "Failure class" not in text or "nothing is excused" not in text:
                self.fail("fail-open: the failure class or its rule was dropped")

        check()
        with (
            mock.patch.object(summary, "class_lines", lambda result: []),
            self.assertRaisesRegex(AssertionError, "fail-open: the failure class"),
        ):
            check()

    def test_a_clean_verdict_with_a_class_is_not_understood_and_shows_the_class(self) -> None:
        text = summary.render(schema_two("clean", failure_class="infrastructure"))
        self.assertIn(summary.NOT_UNDERSTOOD, text)
        self.assertIn("Failure class as written: **infrastructure**", text)

    def test_a_clean_result_shows_no_class_line(self) -> None:
        text = summary.render(schema_two("clean"))
        self.assertNotIn("Failure class", text)
        self.assertNotIn("nothing is excused", text)

    def test_the_disk_floor_the_lowest_free_and_the_pull_seconds_are_shown(self) -> None:
        text = summary.render(schema_two("clean"))
        self.assertIn("Runner disk: lowest free 9000 MiB (the floor was 4096 MiB).", text)
        self.assertIn("Image pull: 12.5 seconds (the image was pulled).", text)
        present = schema_two("clean", image_pull={"seconds": 0.2, "was_present": True})
        self.assertIn(
            "Image pull: 0.2 seconds (the image was already there).", summary.render(present)
        )
        unwatched = schema_two("clean", resources={"floor_mib": 0, "lowest_disk_free_mib": 7})
        self.assertIn("lowest free 7 MiB (the floor was not watched)", summary.render(unwatched))

    def test_a_resource_value_that_is_not_a_number_is_not_printed(self) -> None:
        odd = schema_two(
            "clean",
            resources={"floor_mib": "x", "lowest_disk_free_mib": f"{ADDRESS}"},
            image_pull={"seconds": True, "was_present": "yes"},
        )
        text = summary.render(odd)
        self.assertNotIn("Runner disk", text)
        self.assertNotIn("Image pull", text)
        self.assertNotIn(ADDRESS, text)
        for value in (float("nan"), float("inf"), -1):
            self.assertNotIn(
                "Image pull", summary.render(schema_two("clean", image_pull={"seconds": value}))
            )

    def test_unknown_future_fields_are_ignored(self) -> None:
        text = summary.render(schema_two("clean", brand_new={"a": [1, 2]}, schema=3))
        self.assertIn("Result: **clean**", text)
        self.assertTrue(summary.understood(schema_two("clean", brand_new=1)))

    def test_the_tools_own_schema_two_result_is_read(self) -> None:
        result = rt.Result(
            "demo",
            OLDER,
            NEWER,
            captures_compared=2,
            not_proven="disk: free 100 MiB under the floor\nsecond line",
            infrastructure_kind="disk",
            floor_mib=4096,
        )
        loaded = json.loads(rt.result_json(result))
        self.assertEqual(loaded["failure_class"], "infrastructure")
        text = summary.render(loaded)
        self.assertIn("Kind of trouble: **disk** (the runner ran short of disk)", text)
        self.assertIn("disk: free 100 MiB under the floor", text)
        self.assertIn("second line", text)


class NothingProvenTest(unittest.TestCase):
    CASES: dict[str, tuple[dict[str, object], str, bool]] = {
        "clean": (schema_two("clean"), "clean", True),
        "leftover": (
            schema_two(
                "leftover",
                failure_class="leftover",
                differences=["left behind: file:/etc/x = f"],
            ),
            "leftover",
            True,
        ),
        "nothing changed": (schema_two(summary.CLEAN_NOTHING_CHANGED), "nothing changed", False),
        "not proven": (
            schema_two("not proven", reason="x", failure_class="not proven"),
            "not proven",
            False,
        ),
        "not understood": ({"verdict": "wat"}, "not understood", False),
    }

    def test_each_result_has_one_standing_and_only_clean_and_leftover_prove(self) -> None:
        for name, (result, standing, proved) in self.CASES.items():
            with self.subTest(name):
                self.assertEqual(summary.standing(result), standing)
                self.assertEqual(standing in summary.PROVING, proved)
        self.assertEqual(summary.standing(None), "no result")
        self.assertEqual(set(summary.PROVING), {"clean", "leftover"})

    def test_the_heading_says_nothing_proven_tonight_for_every_leg_that_proved_nothing(
        self,
    ) -> None:
        for name, (result, _, proved) in self.CASES.items():
            with self.subTest(name):
                first = summary.render(result).splitlines()[0]
                self.assertEqual("nothing proven tonight" in first, not proved)
        self.assertIn("nothing proven tonight", summary.missing("no result file").splitlines()[0])

    def test_no_leg_ever_says_the_host_matched(self) -> None:
        for name, (result, _, _) in self.CASES.items():
            with self.subTest(name):
                self.assertNotIn("matched", summary.render(result).lower())
        self.assertNotIn("matched", summary.missing("x").lower())
        source = Path(summary.__file__).read_text(encoding="utf-8")
        self.assertNotIn("matched the control", source)

    def test_sabotage_a_clean_text_that_says_matched_is_red(self) -> None:
        def check() -> None:
            if "matched" in summary.render(schema_two("clean")).lower():
                self.fail("fail-open: a leg said the host matched")

        check()
        real = summary.verdict_lines

        def matched(verdict: str, result: Mapping[str, object]) -> list[str]:
            return ["The returned container matched the control.", *real(verdict, result)[:0]]

        with (
            mock.patch.object(summary, "verdict_lines", matched),
            self.assertRaisesRegex(AssertionError, "fail-open: a leg said the host matched"),
        ):
            check()

    def run_main(self, argv: list[str]) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = summary.main(argv)
        return code, out.getvalue()

    def write(self, result: object) -> str:
        path = Path(tempfile.mkdtemp()) / "result.json"
        path.write_text(json.dumps(result), encoding="utf-8")
        return str(path)

    def test_annotate_prints_one_notice_for_a_pair_that_changed_nothing_and_exits_zero(
        self,
    ) -> None:
        code, text = self.run_main(
            [self.write(schema_two(summary.CLEAN_NOTHING_CHANGED)), "--annotate"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(text, summary.NOTICE + "\n")
        self.assertTrue(text.startswith("::notice "))
        self.assertNotIn("::error", text)
        self.assertNotIn("\n", text.rstrip("\n"))

    def test_annotate_prints_nothing_for_any_other_leg_and_never_hides_a_failure(self) -> None:
        for name in ("clean", "leftover", "not proven", "not understood"):
            with self.subTest(name):
                result, _, _ = self.CASES[name]
                code, text = self.run_main([self.write(result), "--annotate"])
                self.assertEqual(text, "", name)
                self.assertEqual(code, 1 if name == "not understood" else 0, name)
        code, text = self.run_main([str(Path(tempfile.mkdtemp()) / "absent.json"), "--annotate"])
        self.assertEqual((code, text), (1, ""))

    def test_sabotage_a_notice_that_replaces_a_failure_is_red(self) -> None:
        def check() -> None:
            code, _ = self.run_main([self.write({"verdict": "wat"}), "--annotate"])
            if code == 0:
                self.fail("fail-open: a notice step turned a result not understood green")

        check()
        with (
            mock.patch.object(summary, "understood", lambda result: True),
            self.assertRaisesRegex(AssertionError, "fail-open: a notice step"),
        ):
            check()

    OLDER, NEWER = "a" * 40, "b" * 40

    def named(self, result: object, *pair: str) -> str:
        argv = [self.write(result), "--annotate"]
        if pair:
            argv += ["--older", pair[0], "--newer", pair[1]]
        return self.run_main(argv)[1]

    def test_a_clean_leg_and_a_leg_that_changed_nothing_name_their_pair_for_a_later_night(
        self,
    ) -> None:
        clean = self.named(schema_two(summary.CLEAN), self.OLDER, self.NEWER)
        self.assertEqual(
            clean,
            f"::notice title={summary.TESTED_TITLE}::standing=clean "
            f"older={self.OLDER} newer={self.NEWER}\n",
        )
        nothing = self.named(schema_two(summary.CLEAN_NOTHING_CHANGED), self.OLDER, self.NEWER)
        self.assertEqual(nothing.splitlines()[0], summary.NOTICE)
        self.assertIn("standing=nothing changed older=", nothing.splitlines()[1])

    def test_a_leftover_names_its_pair_as_a_leftover_never_as_clean(self) -> None:
        text = self.named(self.CASES["leftover"][0], self.OLDER, self.NEWER)
        self.assertEqual(
            text,
            f"::notice title={summary.TESTED_TITLE}::standing=leftover "
            f"older={self.OLDER} newer={self.NEWER}\n",
        )

    def test_a_failure_or_a_short_id_names_no_pair(self) -> None:
        for name in ("not proven", "not understood"):
            with self.subTest(name):
                self.assertEqual(self.named(self.CASES[name][0], self.OLDER, self.NEWER), "")
        self.assertEqual(self.named(schema_two(summary.CLEAN), "abc1234", "def5678"), "")
        self.assertEqual(self.named(schema_two(summary.CLEAN)), "")

    def test_sabotage_a_leftover_named_as_clean_is_red(self) -> None:
        def check() -> None:
            if "standing=clean" in self.named(self.CASES["leftover"][0], self.OLDER, self.NEWER):
                self.fail("fail-open: a pair with a leftover was named as proven clean")

        check()
        original = summary.tested_notice
        with (
            mock.patch.object(
                summary, "tested_notice", lambda _stood, o, n: original(summary.STAND_CLEAN, o, n)
            ),
            self.assertRaisesRegex(AssertionError, "fail-open: a pair with a leftover"),
        ):
            check()

    def test_the_proof_file_says_what_the_leg_stood_at_and_whether_it_proved_something(
        self,
    ) -> None:
        for name, (result, standing, proved) in self.CASES.items():
            with self.subTest(name):
                target = Path(tempfile.mkdtemp()) / "deeper" / "proof-0.json"
                self.run_main([self.write(result), "--proof", str(target)])
                self.assertEqual(
                    json.loads(target.read_text(encoding="utf-8")),
                    {"standing": standing, "proved": proved},
                )
        target = Path(tempfile.mkdtemp()) / "proof-1.json"
        code, _ = self.run_main(
            [str(Path(tempfile.mkdtemp()) / "absent.json"), "--proof", str(target)]
        )
        self.assertEqual(code, 1)
        self.assertEqual(
            json.loads(target.read_text(encoding="utf-8")),
            {"standing": "no result", "proved": False},
        )


class RedactTest(unittest.TestCase):
    """The second lock: what the summary hides from a reason line, and what it must leave alone."""

    NAMED = {"host": "app1"}
    V6 = (
        "2001:db8::1",
        "2001:0db8:0000:0000:0000:0000:0000:0001",
        "2001:db8:0:0:0:0:0:1",
        "fe80::1",
        "::1",
        "::ffff:192.0.2.1",
        "64:ff9b::192.0.2.33",
        "2001:DB8::ABCD",
        "fe80::1%eth0",
        "fe80::a:b:c:d%enp0s31f6",
    )

    def hidden(self, text: str) -> str:
        return summary.redact(text, self.NAMED)

    def check_every_v6_form_is_hidden(self, redact: object) -> None:
        for address in self.V6:
            for form in (
                "{}",
                "at {} refused",
                "[{}]",
                "[{}]:22",
                "http://[{}]:8080/x",
                "see {}.",
                "peer {}: refused",
            ):
                line = form.format(address)
                out = redact(line, self.NAMED)  # type: ignore[operator]
                zone = address.split("%")[0]
                if zone in out or address in out:
                    self.fail(f"leaks an IPv6 address: {line!r} -> {out!r}")

    def test_every_textual_form_of_an_ipv6_address_is_hidden(self) -> None:
        self.check_every_v6_form_is_hidden(summary.redact)

    def test_sabotage_hiding_only_ipv4_is_red(self) -> None:
        def v4_only(text: str, result: Mapping[str, object]) -> str:
            return summary.ADDRESS.sub("[address]", text)

        with self.assertRaisesRegex(AssertionError, "leaks an IPv6 address"):
            self.check_every_v6_form_is_hidden(v4_only)

    def test_an_ipv6_address_is_one_marker_with_its_brackets_port_and_zone(self) -> None:
        self.assertEqual(self.hidden("[2001:db8::1]:22 up"), "[address] up")
        self.assertEqual(self.hidden("fe80::1%eth0 up"), "[address] up")
        self.assertEqual(self.hidden("peer fe80::1: refused"), "peer [address]: refused")
        self.assertEqual(self.hidden("1.2.3.4:22"), "[address]:22")

    NOT_ADDRESSES = (
        "mac aa:bb:cc:dd:ee:ff",
        "mac aa-bb-cc-dd-ee-ff",
        "at 12:34:56 today",
        "at 12:34 today",
        "ratio 1:2",
        "sha " + ":".join(["ab", "cd", "ef", "01", "23", "45", "67", "89"] * 4),
        "std::string and Foo::Bar::baz",
        "ansible.builtin::copy and community.general::x",
        "a lone :: or ::: or a :: b",
        "[ok]: done",
        "TASK [../roles/host_look : Install the file] ******",
    )

    def check_nothing_else_is_taken_for_an_address(self, redact: object) -> None:
        for line in self.NOT_ADDRESSES:
            out = redact(line, self.NAMED)  # type: ignore[operator]
            if out != line:
                self.fail(f"over-hidden: {line!r} -> {out!r}")

    def test_a_mac_a_time_a_colon_digest_and_a_double_colon_name_are_left_alone(self) -> None:
        self.check_nothing_else_is_taken_for_an_address(summary.redact)

    def test_sabotage_hiding_every_run_with_two_colons_is_red(self) -> None:
        crude = re.compile(r"[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*")

        def crude_redact(text: str, result: Mapping[str, object]) -> str:
            return crude.sub("[address]", text)

        with self.assertRaisesRegex(AssertionError, "over-hidden"):
            self.check_nothing_else_is_taken_for_an_address(crude_redact)

    def test_a_path_is_not_taken_for_a_long_value_but_a_key_is(self) -> None:
        path = "/usr/share/zoneinfo/America/Argentina/Buenos_Aires"
        self.assertEqual(self.hidden(f"read {path} ok"), f"read {path} ok")
        key = "AAAAC3NzaC1lZDI1NTE5AAAAIHxkYCNIEe+xhVqqXaewtqQI29pGy6rHp3bmOOIuo8ul"
        self.assertEqual(self.hidden(f"key {key}"), "key [long value]")
        self.assertEqual(self.hidden(f"digest {SHA}"), "digest [long value]")

    def test_sabotage_a_long_value_rule_that_takes_a_slash_is_red(self) -> None:
        slashed = re.compile(r"[A-Za-z0-9+/=]{32,}")
        path = "/usr/share/zoneinfo/America/Argentina/Buenos_Aires"

        def slashed_redact(text: str, result: Mapping[str, object]) -> str:
            return slashed.sub("[long value]", text)

        with self.assertRaises(AssertionError):
            self.assertEqual(slashed_redact(f"read {path} ok", self.NAMED), f"read {path} ok")

    def test_the_scenario_name_is_hidden_as_a_whole_word_everywhere_it_stands_alone(self) -> None:
        self.assertEqual(
            self.hidden("/opt/app1/bin/app1-run and app1-tools in [app1]"),
            "/opt/[host]/bin/[host]-run and [host]-tools in [[host]]",
        )
        self.assertEqual(
            self.hidden("app1x app10 myapp1 appt1 app_1"), "app1x app10 myapp1 appt1 app_1"
        )

    def test_sabotage_replacing_the_scenario_name_inside_a_word_is_red(self) -> None:
        def anywhere(text: str, result: Mapping[str, object]) -> str:
            return text.replace(str(result["host"]), "[host]")

        with self.assertRaises(AssertionError):
            self.assertEqual(anywhere("myapp1 app10", self.NAMED), "myapp1 app10")

    def test_what_it_does_not_hide_is_a_host_name_and_a_short_key(self) -> None:
        line = "ssh other.example key AAAAC3NzaC1lZDI1NTE5AAAA"
        self.assertEqual(self.hidden(line), line)

    def test_the_readme_says_what_is_hidden_and_what_is_not(self) -> None:
        readme = (Path(__file__).parent / "README.md").read_text(encoding="utf-8")
        flat = " ".join(readme.split())
        for words in (
            "IPv4 and IPv6 addresses",
            "long encoded values",
            "the scenario's name",
            "a host name",
            "a short key",
            "second lock",
        ):
            self.assertIn(words, flat)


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
