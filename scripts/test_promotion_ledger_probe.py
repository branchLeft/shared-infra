"""Tests of the anonymous probes of the promotion-ledger folder (scripts/promotion_ledger_probe.py)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import promotion_ledger_probe as probe

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "hetzner" / "promotionLedgerBucket.ts"


def program_constant(name: str) -> str:
    match = re.search(rf"export const {name} = '([^']*)';", PROGRAM.read_text(encoding="utf-8"))
    assert match, name
    return match.group(1)


def run_with(codes: tuple[int, int, int], out: list[str]) -> int:
    probes = probe.probes(probe.DEFAULT_ENDPOINT, probe.DEFAULT_BUCKET)
    by_url = {p.url: code for p, code in zip(probes, codes, strict=True)}
    return probe.run(probes, lambda url: by_url[url], out.append)


class ProbeRules(unittest.TestCase):
    def test_the_defaults_are_the_program_bucket_folder_and_body(self) -> None:
        self.assertEqual(probe.DEFAULT_BUCKET, program_constant("PROMOTION_LEDGER_BUCKET"))
        self.assertEqual(probe.FOLDER, program_constant("PROMOTION_LEDGER_PREFIX"))
        self.assertEqual(probe.READ_CHECK, program_constant("PROMOTION_LEDGER_READ_CHECK_NAME"))

    def test_the_get_probes_the_stacks_read_check_object_and_holds_on_200_only(self) -> None:
        check = probe.probes(probe.DEFAULT_ENDPOINT, probe.DEFAULT_BUCKET)[0]
        self.assertTrue(check.url.endswith(f"/{probe.FOLDER}{probe.READ_CHECK}"), check.url)
        for code, held in ((200, True), (404, False), (403, False), (500, False)):
            self.assertIs(check.holds(code), held, code)

    def test_both_listings_hold_on_403_only(self) -> None:
        for check in probe.probes(probe.DEFAULT_ENDPOINT, probe.DEFAULT_BUCKET)[1:]:
            self.assertTrue(check.holds(403))
            for code in (200, 404, 500):
                self.assertFalse(check.holds(code), (check.name, code))

    def test_a_clean_bucket_passes_and_names_each_probe(self) -> None:
        lines: list[str] = []
        self.assertEqual(run_with((200, 403, 403), lines), 0)
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(line.startswith("PASS ") for line in lines), lines)

    def test_one_listable_folder_fails_the_run_and_says_which(self) -> None:
        lines: list[str] = []
        self.assertEqual(run_with((200, 200, 403), lines), 1)
        self.assertEqual(lines[1], "FAIL anonymous list of the folder: 200, expected 403")

    def test_a_refused_get_fails_the_run(self) -> None:
        probes = probe.probes(probe.DEFAULT_ENDPOINT, probe.DEFAULT_BUCKET)
        self.assertEqual(probe.run(probes, lambda _url: 403, lambda _line: None), 1)


if __name__ == "__main__":
    unittest.main()
