"""Tests for accepted_gaps.py: demo1 has no automatic return, and the list cannot quietly grow.

The real list and the README section are read as they stand. Each guard then has a sabotage case:
the same check run on an input with the guard's subject broken must name it. See accepted_gaps.md.
"""

from __future__ import annotations

import json
import re
import unittest
from dataclasses import replace

import accepted_gaps as ag
import release_cut as rc

# The hosts that have no automatic return. Adding one needs its entry, its README line and this
# set edited together, in a pull request the owner reads.
PINNED_HOSTS = frozenset({"demo1"})
DEMO1_WORDS = {
    "gap": "no automatic return",
    "covered": "container apply and re-apply test only",
    "later": "a push-route return can be added later",
}


def real_gaps() -> ag.Gaps:
    return ag.read_gaps()


def real_delivered() -> rc.Delivered:
    return rc.read_delivered()


def real_readme() -> str:
    return ag.README_PATH.read_text(encoding="utf-8")


def growth_problems(gaps: ag.Gaps) -> list[str]:
    """Name each host in the list that this test does not pin, and each pinned host it lacks."""
    listed = frozenset(gaps.no_return)
    found = [
        f"{host} is on the list but not pinned in this test"
        for host in sorted(listed - PINNED_HOSTS)
    ]
    found += [f"{host} is pinned but not on the list" for host in sorted(PINNED_HOSTS - listed)]
    return found


def entry_for(route: str) -> ag.Entry:
    return ag.Entry(route, "no automatic return", "a test", "later", "a stated reason")


def document(section: dict[str, dict[str, str]]) -> str:
    return json.dumps({"schema": 1, ag.SECTION: section})


def fields(**changes: str) -> dict[str, str]:
    base = {name: f"text of {name}" for name in ag.FIELDS}
    base.update(changes)
    return base


class RealListTests(unittest.TestCase):
    def test_the_list_is_exactly_the_pinned_hosts(self) -> None:
        self.assertEqual(growth_problems(real_gaps()), [])

    def test_demo1_entry_pins_its_gap_covered_later_and_route(self) -> None:
        entry = real_gaps().no_return["demo1"]
        for name, words in DEMO1_WORDS.items():
            self.assertEqual(getattr(entry, name), words)
        self.assertEqual(entry.route, "push")

    def test_each_entry_names_a_delivered_host_on_its_route(self) -> None:
        self.assertEqual(ag.route_problems(real_gaps(), real_delivered()), [])

    def test_the_readme_section_agrees_with_the_list(self) -> None:
        self.assertEqual(ag.readme_problems(real_gaps(), real_readme()), [])

    def test_demo1_is_not_a_return_candidate_and_the_others_are(self) -> None:
        delivered = real_delivered()
        candidates = ag.return_candidates(delivered, real_gaps())
        self.assertNotIn("demo1", candidates)
        self.assertEqual(candidates, frozenset(delivered.routes) - {"demo1"})
        self.assertEqual(ag.counted_problems(candidates, real_gaps()), [])


class GrowthTests(unittest.TestCase):
    def test_a_host_added_with_a_full_entry_is_not_pinned(self) -> None:
        gaps = real_gaps()
        grown = ag.Gaps({**gaps.no_return, "app1": entry_for("pull")})
        self.assertEqual(
            growth_problems(grown), ["app1 is on the list but not pinned in this test"]
        )

    def test_a_pinned_host_taken_off_is_named(self) -> None:
        self.assertEqual(growth_problems(ag.Gaps({})), ["demo1 is pinned but not on the list"])

    def test_a_host_without_a_reason_is_refused(self) -> None:
        for broken in ("", "   "):
            with self.subTest(reason=broken), self.assertRaises(ag.GapsError) as caught:
                ag.load_gaps(document({"app1": fields(reason=broken)}))
            self.assertIn("'app1'", str(caught.exception))
            self.assertIn("reason", str(caught.exception))

    def test_a_missing_or_extra_field_is_refused(self) -> None:
        missing = {k: v for k, v in fields().items() if k != "reason"}
        for broken in (missing, {**fields(), "extra": "x"}):
            with self.subTest(keys=sorted(broken)), self.assertRaises(ag.GapsError):
                ag.load_gaps(document({"app1": broken}))

    def test_a_key_given_twice_and_other_shapes_are_refused(self) -> None:
        twice = '{"schema": 1, "no_automatic_return": {}, "no_automatic_return": {}}'
        for text in (twice, "[]", "not json", '{"schema": 2, "no_automatic_return": {}}'):
            with self.subTest(text=text), self.assertRaises(ag.GapsError):
                ag.load_gaps(text)
        with self.assertRaises(ag.GapsError):
            ag.load_gaps(document({"App 1": fields()}))

    def test_a_host_that_is_not_delivered_or_on_another_route_is_named(self) -> None:
        delivered = real_delivered()
        stranger = ag.Gaps({"nohost": entry_for("pull")})
        self.assertEqual(
            ag.route_problems(stranger, delivered),
            ["nohost has an entry but is not a delivered host"],
        )
        wrong = ag.Gaps({"demo1": replace(real_gaps().no_return["demo1"], route="pull")})
        self.assertEqual(len(ag.route_problems(wrong, delivered)), 1)
        self.assertIn("demo1", ag.route_problems(wrong, delivered)[0])


class FailClosedTests(unittest.TestCase):
    def test_a_wrong_route_raises_and_never_shortens_the_answer(self) -> None:
        delivered = real_delivered()
        self.assertEqual(delivered.routes["app1"], "pull")
        wrong = ag.Gaps({"app1": entry_for("push")})
        with self.assertRaises(ag.GapsError) as caught:
            ag.return_candidates(delivered, wrong)
        self.assertIn("app1", str(caught.exception))
        self.assertIn("route push", str(caught.exception))

    def test_an_entry_for_a_host_that_is_not_delivered_raises(self) -> None:
        with self.assertRaises(ag.GapsError) as caught:
            ag.return_candidates(real_delivered(), ag.Gaps({"nohost": entry_for("pull")}))
        self.assertIn("nohost", str(caught.exception))

    def test_the_real_list_still_answers(self) -> None:
        # ops1 is held out under excluded while its routine apply fails (see delivered_hosts.json):
        # 7 delivered hosts less the one gap (demo1) is 6 while it is held.
        self.assertEqual(len(ag.return_candidates(real_delivered(), real_gaps())), 6)

    def test_a_schema_that_is_not_exactly_the_integer_is_refused(self) -> None:
        for schema in ("true", "1.0", '"1"', "2"):
            text = '{"schema": ' + schema + ', "no_automatic_return": {}}'
            with self.subTest(schema=schema), self.assertRaises(ag.GapsError):
                ag.load_gaps(text)
        self.assertEqual(ag.load_gaps('{"schema": 1, "no_automatic_return": {}}').no_return, {})


class CountingTests(unittest.TestCase):
    def test_counting_demo1_is_named(self) -> None:
        counted = [*ag.return_candidates(real_delivered(), real_gaps()), "demo1"]
        found = ag.counted_problems(counted, real_gaps())
        self.assertEqual(len(found), 1)
        self.assertIn("demo1 is counted as return-proven", found[0])

    def test_a_count_that_ignores_the_list_is_red(self) -> None:
        # Stand-in for return_candidates with the exclusion cut out: every delivered host.
        every_host = frozenset(real_delivered().routes)
        self.assertEqual(len(ag.counted_problems(every_host, real_gaps())), 1)
        self.assertEqual(ag.counted_problems(every_host, ag.Gaps({})), [])

    def test_any_listed_host_is_named_whatever_its_name(self) -> None:
        gaps = ag.Gaps({"app1": entry_for("pull"), "db1": entry_for("pull")})
        found = ag.counted_problems({"app1", "db1", "edge1"}, gaps)
        self.assertEqual([line.split()[0] for line in found], ["app1", "db1"])


class ReadmeTests(unittest.TestCase):
    def sabotaged(self, old: str, new: str) -> str:
        """Replace the last occurrence of ``old``, which is the one in the entry's own line."""
        text = real_readme()
        pattern = r"\s+".join(re.escape(word) for word in old.split())
        found = list(re.finditer(pattern, text))
        self.assertTrue(found)
        last = found[-1]
        return text[: last.start()] + new + text[last.end() :]

    def test_a_host_in_the_readme_only_is_named(self) -> None:
        text = self.sabotaged("- `demo1`: ", "- `app1`: no automatic return; nothing.\n- `demo1`: ")
        self.assertEqual(
            ag.readme_problems(real_gaps(), text),
            ["app1 is in the README section but has no entry in accepted_gaps.json"],
        )

    def test_a_host_in_the_list_only_is_named(self) -> None:
        grown = ag.Gaps({**real_gaps().no_return, "app1": entry_for("pull")})
        self.assertEqual(
            ag.readme_problems(grown, real_readme()),
            ["app1 has an entry but no line in the README section 'Accepted gaps'"],
        )

    def test_a_changed_word_in_the_readme_is_named(self) -> None:
        for name, words in DEMO1_WORDS.items():
            with self.subTest(field=name):
                text = self.sabotaged(words, "something else")
                found = ag.readme_problems(real_gaps(), text)
                self.assertEqual(
                    found, ["demo1: the README line is not the rendering of its entry"]
                )

    def test_the_reason_missing_from_the_readme_is_named(self) -> None:
        reason = real_gaps().no_return["demo1"].reason
        text = real_readme().replace(" ".join(reason.split()[:5]), "-")
        found = ag.readme_problems(real_gaps(), text)
        self.assertEqual(found, ["demo1: the README line is not the rendering of its entry"])

    def test_a_waiver_appended_to_the_line_is_named(self) -> None:
        text = self.sabotaged(
            "no return route exists for the push route.",
            "no return route exists for the push route. No proof of a return is needed.",
        )
        self.assertEqual(
            ag.readme_problems(real_gaps(), text),
            ["demo1: the README line is not the rendering of its entry"],
        )

    def test_a_negated_lead_is_named(self) -> None:
        text = self.sabotaged(
            "- `demo1`: no automatic return;",
            "- `demo1`: it is false that there is no automatic return;",
        )
        self.assertEqual(
            ag.readme_problems(real_gaps(), text),
            ["demo1: the README line is not the rendering of its entry"],
        )

    def test_the_opening_paragraph_cut_or_reversed_is_named(self) -> None:
        opening = "the opening paragraph of 'Accepted gaps' is not the text the check holds"
        cut = self.sabotaged(ag.README_PREAMBLE, "A host listed here has no automatic return.")
        reversed_ = self.sabotaged(
            "has no automatic return, and a result for it is never counted as a return proven.",
            "is counted as a return proven.",
        )
        for label, text in (("cut", cut), ("reversed", reversed_)):
            with self.subTest(case=label):
                self.assertEqual(ag.readme_problems(real_gaps(), text), [opening])

    def test_text_after_the_lines_is_named(self) -> None:
        text = self.sabotaged(
            "no return route exists for the push route.",
            "no return route exists for the push route.\n\nThis gap is waived.",
        )
        found = ag.readme_problems(real_gaps(), text)
        self.assertEqual(len(found), 1)
        self.assertIn("neither the opening paragraph nor a line", found[0])

    def test_a_rewrapped_but_equal_section_is_accepted(self) -> None:
        text = real_readme().replace(
            "a push-route return can\n  be added later.",
            "a push-route\n  return can be added later.",
        )
        self.assertNotEqual(text, real_readme())
        self.assertEqual(ag.readme_problems(real_gaps(), text), [])

    def test_the_section_missing_or_twice_is_named(self) -> None:
        without = self.sabotaged("### Accepted gaps", "### Something else")
        self.assertIn("found 0", ag.readme_problems(real_gaps(), without)[0])
        twice = real_readme() + "\n### Accepted gaps\n"
        self.assertIn("found 2", ag.readme_problems(real_gaps(), twice)[0])

    def test_the_section_ends_at_the_next_heading(self) -> None:
        text = "### Accepted gaps\n\n- `demo1`: a\n\n### Other\n\n- `app1`: b\n"
        self.assertEqual(list(ag.readme_parts(ag.readme_section(text))[1]), ["demo1"])


if __name__ == "__main__":
    unittest.main()
