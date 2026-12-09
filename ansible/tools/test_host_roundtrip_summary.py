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
