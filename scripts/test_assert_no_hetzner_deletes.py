#!/usr/bin/env python3
"""Unit tests for assert-no-hetzner-deletes.

Each test aims at a plan the gate might misread, e.g. a mis-parsed URN or a waved-through op.
"""

import contextlib
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


from script_loader import load_script


guard = load_script(
    pathlib.Path(__file__).resolve().parent / "assert-no-hetzner-deletes.py",
    "assert_no_hetzner_deletes",
)


_STACK = "urn:pulumi:production::branchleft-mail::"
_URN_MX1 = f"{_STACK}hcloud:index/server:Server::mx1"
_URN_FIREWALL = f"{_STACK}hcloud:index/firewall:Firewall::mail-firewall"
_URN_ROUTE = (
    "urn:pulumi:production::branchleft-hetzner-network::"
    "hcloud:index/networkRoute:NetworkRoute::platform-internet-egress"
)
_URN_CHILD = (
    "urn:pulumi:production::branchleft-hetzner-estate::"
    "branchleft:hetznerHost:Host$hcloud:index/server:Server::edge1-server"
)


_URN_ZONE = (
    "urn:pulumi:production::branchleft-hetzner-dns::"
    "hcloud:index/zone:Zone::branchleft-co-uk"
)
_URN_RRSET = (
    "urn:pulumi:production::branchleft-hetzner-dns::"
    "hcloud:index/zoneRrset:ZoneRrset::branchleft-co-uk-www-a"
)


def _plan(*steps):
    return {"steps": [{"op": op, "urn": urn} for op, urn in steps]}


class SplitUrnTests(unittest.TestCase):
    def test_plain_urn(self):
        self.assertEqual(
            guard._split_urn(_URN_MX1), ("hcloud:index/server:Server", "mx1")
        )

    def test_parent_chain_resolves_to_leaf_type(self):
        # A component's child carries `<parent>$<type>` in the type segment;
        # protection has to key on the leaf type or every Host child escapes.
        self.assertEqual(
            guard._split_urn(_URN_CHILD), ("hcloud:index/server:Server", "edge1-server")
        )

    def test_non_urn_raises(self):
        with self.assertRaises(ValueError):
            guard._split_urn("urn:pulumi:production")


class DestructiveStepsTests(unittest.TestCase):
    def test_clean_plan_is_empty(self):
        self.assertEqual(
            guard.destructive_steps(_plan(("same", _URN_MX1), ("update", _URN_FIREWALL))),
            [],
        )

    def test_delete_of_protected_type_is_found(self):
        self.assertEqual(
            guard.destructive_steps(_plan(("delete", _URN_MX1))), [("mx1", "delete")]
        )

    def test_an_unknown_op_kind_on_a_protected_type_is_reported(self):
        # Default deny: a step kind this gate has never seen is destructive
        # until it is listed as leaving the resource in place.
        self.assertEqual(
            guard.destructive_steps(_plan(("zz-unknown-kind", _URN_MX1))),
            [("mx1", "zz-unknown-kind")],
        )

    def test_every_destroying_op_on_a_protected_type_is_reported(self):
        for op in (
            "delete",
            "replace",
            "create-replacement",
            "delete-replaced",
            "read-replacement",
            "import-replacement",
            "discard",
            "discard-replaced",
            "remove-pending-replace",
        ):
            with self.subTest(op=op):
                self.assertEqual(
                    guard.destructive_steps(_plan((op, _URN_MX1))), [("mx1", op)]
                )

    def test_every_harmless_op_on_a_protected_type_is_not_reported(self):
        for op in sorted(guard.HARMLESS_OPS):
            with self.subTest(op=op):
                self.assertEqual(guard.destructive_steps(_plan((op, _URN_MX1))), [])

    def test_the_harmless_ops_are_exactly_these_six(self):
        # Adding a kind here is a reviewed edit: it is the list that lets a
        # step on a protected type pass unreported.
        self.assertEqual(
            guard.HARMLESS_OPS,
            frozenset({"same", "create", "update", "read", "refresh", "import"}),
        )

    def test_an_unknown_op_kind_on_an_unprotected_type_is_not_reported(self):
        self.assertEqual(guard.destructive_steps(_plan(("zz-unknown-kind", _URN_ROUTE))), [])

    def test_component_child_is_protected_through_parent_chain(self):
        self.assertEqual(
            guard.destructive_steps(_plan(("delete", _URN_CHILD))),
            [("edge1-server", "delete")],
        )

    def test_network_route_is_deliberately_unprotected(self):
        self.assertEqual(guard.destructive_steps(_plan(("delete", _URN_ROUTE))), [])

    def test_dns_zone_delete_and_replace_are_found(self):
        # Losing the zone takes the website, the edge and mail down together.
        for op in ("delete", "replace", "create-replacement", "delete-replaced"):
            with self.subTest(op=op):
                self.assertEqual(
                    guard.destructive_steps(_plan((op, _URN_ZONE))),
                    [("branchleft-co-uk", op)],
                )

    def test_dns_record_delete_is_deliberately_unprotected(self):
        # Removing a record must stay an ordinary apply.
        self.assertEqual(
            guard.destructive_steps(
                _plan(("delete", _URN_RRSET), ("replace", _URN_RRSET), ("update", _URN_RRSET))
            ),
            [],
        )

    def test_missing_steps_raises_instead_of_passing(self):
        # "I found no steps" and "there are no destructive steps" must not
        # share an exit path.
        for bad in ({}, {"steps": "nope"}, {"steps": [{"op": "delete"}]}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    guard.destructive_steps(bad)


class VerifyCoverageTests(unittest.TestCase):
    def _run(self, dirname, source):
        with tempfile.TemporaryDirectory() as root:
            directory = pathlib.Path(root) / dirname
            directory.mkdir()
            (directory / "program.ts").write_text(source, encoding="utf-8")
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                result = guard.verify_coverage(str(directory))
            return result, buffer.getvalue()

    def test_mail_with_both_constructors_passes(self):
        result, _ = self._run(
            "mail",
            "new hcloud.Server('mx1', {});\nnew hcloud.Firewall('mail-firewall', {});\n",
        )
        self.assertEqual(result, 0)

    def test_missing_constructor_fails(self):
        result, output = self._run("mail", "new hcloud.Server('mx1', {});\n")
        self.assertEqual(result, 1)
        self.assertIn("hcloud.Firewall", output)

    def test_mention_in_comment_does_not_count(self):
        result, _ = self._run(
            "mail",
            "new hcloud.Server('mx1', {});\n// hcloud.Firewall lives elsewhere now\n",
        )
        self.assertEqual(result, 1)

    def test_unknown_directory_fails_closed(self):
        # A program dir the map has never heard of must fail, not skip: a new
        # Hetzner project added without coverage is exactly the erosion the
        # map exists to catch.
        result, output = self._run("brand-new-stack", "new hcloud.Server('x', {});\n")
        self.assertEqual(result, 1)
        self.assertIn("COVERAGE_BY_DIR", output)

    def test_empty_directory_fails(self):
        with tempfile.TemporaryDirectory() as root:
            directory = pathlib.Path(root) / "mail"
            directory.mkdir()
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                result = guard.verify_coverage(str(directory))
        self.assertEqual(result, 1)

    def test_nonexistent_directory_fails(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            result = guard.verify_coverage("/nonexistent/path/mail")
        self.assertEqual(result, 1)


class CoverageMapTests(unittest.TestCase):
    def test_the_hetzner_map_expects_the_zone_constructor(self):
        self.assertIn("hcloud.Zone", guard.COVERAGE_BY_DIR["hetzner"])

    def test_hetzner_without_a_zone_declaration_fails(self):
        with tempfile.TemporaryDirectory() as root:
            directory = pathlib.Path(root) / "hetzner"
            directory.mkdir()
            (directory / "program.ts").write_text(
                "new hcloud.Network('n', {});\nnew hcloud.NetworkSubnet('s', {});\n"
                "new Host({});\n// hcloud.Zone lives elsewhere now\n",
                encoding="utf-8",
            )
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                result = guard.verify_coverage(str(directory))
        self.assertEqual(result, 1)
        self.assertIn("hcloud.Zone", buffer.getvalue())

    def test_real_program_dirs_satisfy_their_own_map(self):
        # The map's fixture claims are only worth anything if the actual
        # committed programs satisfy them. Run coverage against the real
        # directories this script will be pointed at in CI.
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        for dirname in guard.COVERAGE_BY_DIR:
            with self.subTest(dirname=dirname):
                buffer = io.StringIO()
                with contextlib.redirect_stdout(buffer):
                    result = guard.verify_coverage(str(repo_root / dirname))
                self.assertEqual(result, 0, buffer.getvalue())


class MainTests(unittest.TestCase):
    def _main(self, argv):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            result = guard.main(argv)
        return result, buffer.getvalue()

    def test_self_test_passes(self):
        result, output = self._main(["prog", "--self-test"])
        self.assertEqual(result, 0, output)

    def test_clean_plan_file_exits_zero(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(_plan(("same", _URN_MX1)), handle)
            path = handle.name
        result, _ = self._main(["prog", path])
        self.assertEqual(result, 0)

    def test_destructive_plan_file_exits_one(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(_plan(("delete", _URN_MX1)), handle)
            path = handle.name
        result, output = self._main(["prog", path])
        self.assertEqual(result, 1)
        self.assertIn("mx1", output)

    def test_unreadable_plan_exits_one_not_zero(self):
        result, _ = self._main(["prog", "/nonexistent/preview.json"])
        self.assertEqual(result, 1)

    def test_malformed_json_exits_one(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write("{not json")
            path = handle.name
        result, _ = self._main(["prog", path])
        self.assertEqual(result, 1)

    def test_usage_error_exits_two(self):
        result, _ = self._main(["prog"])
        self.assertEqual(result, 2)


class SabotageTests(unittest.TestCase):
    """Put word matching back in a copy of the script and require the named
    tests to go red there; the unmodified copy must be green."""

    HERE = pathlib.Path(__file__).resolve().parent
    SCRIPT = "assert-no-hetzner-deletes.py"
    COPIED = (SCRIPT, "test_assert_no_hetzner_deletes.py", "script_loader.py")
    RULE = "        if op in HARMLESS_OPS:\n            continue\n"
    WORD_MATCHING = (
        '        if op in HARMLESS_OPS or not any(word in op for word in ("delete", "replace")):\n'
        "            continue\n"
    )
    EXPECTED_RED = {
        "test_an_unknown_op_kind_on_a_protected_type_is_reported",
        "test_every_destroying_op_on_a_protected_type_is_reported",
    }

    def run_copy(self, sabotaged):
        with tempfile.TemporaryDirectory(prefix="hetzner-deletes-sabotage-") as tmp:
            for name in self.COPIED:
                shutil.copy(self.HERE / name, tmp)
            if sabotaged:
                target = pathlib.Path(tmp, self.SCRIPT)
                text = target.read_text(encoding="utf-8")
                self.assertEqual(text.count(self.RULE), 1, "the rule moved, update the sabotage")
                target.write_text(text.replace(self.RULE, self.WORD_MATCHING), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-m", "unittest", "test_assert_no_hetzner_deletes.DestructiveStepsTests", "-v"],
                cwd=tmp,
                capture_output=True,
                text=True,
                check=False,
            )

    def test_word_matching_turns_the_default_deny_tests_red(self):
        red = self.run_copy(sabotaged=True)
        self.assertNotEqual(red.returncode, 0, "word matching stayed green")
        failed = set(re.findall(r"^(?:FAIL|ERROR): (\w+) \(", red.stderr, re.MULTILINE))
        self.assertEqual(failed, self.EXPECTED_RED, red.stderr)

    def test_the_unmodified_copy_is_green(self):
        green = self.run_copy(sabotaged=False)
        self.assertEqual(green.returncode, 0, green.stderr)


if __name__ == "__main__":
    unittest.main()
