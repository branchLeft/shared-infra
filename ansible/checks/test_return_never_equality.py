"""The never-list changes no decision: a recorded sample, judged again, must read the same.

``return_never_sample.json`` holds what the rules gave before the never-list replaced the three
role lists: the class of every payload kind of every role, and, for each of the last 250
adjacent first-parent commit pairs of main at that time, the changed paths under ansible/ and
.github/ that reach a host (a path elsewhere is read only through a reference, so it is empty
here; leaving them out also keeps the sample from naming the pending-role scripts), the
host-less class and the class for each of the eight delivered hosts (each host applying the
roles it applied then). The test judges the same inputs with the rules now in the checkout and
requires every class to be the one recorded. A relaxed entry, a dropped prefix or a new refusal
turns it red naming the path. Changing the sample is the owner's approval of the change: it lives
under ansible/checks/. See risk_class.md, "The never-list".
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import cast

import return_never_record as recorder
from risk_class import (
    NO_OUTSIDE,
    REPO_ROOT,
    HostApplies,
    Link,
    Outside,
    Rules,
    host_verdict,
    load_rules,
    verdict,
)
from test_risk_class import LIST_TEXT, NEVER_TEXT

SAMPLE_PATH = Path(__file__).resolve().parent / "return_never_sample.json"
CLASSES = {letter: name for name, letter in recorder.LETTERS.items()}


def decode(text: str) -> dict[str, object]:
    """Return the recorded sample as classes by name: probes, applied roles and pairs."""
    document = recorder.parse(text)
    kinds = cast("list[str]", document["kinds"])
    hosts = cast("list[str]", document["hosts"])
    commits = cast("list[str]", document["commits"])
    probes: list[dict[str, str]] = []
    for role, letters in sorted(cast("dict[str, str]", document["probes"]).items()):
        for kind, letter in zip(kinds, letters, strict=True):
            probes.append({"path": f"ansible/roles/{role}/{kind}", "cls": CLASSES[letter]})
    for path, letters in sorted(cast("dict[str, str]", document["path_probes"]).items()):
        probes.append({"path": path, "cls": CLASSES[letters]})
    listed = cast("dict[str, list[str]]", document["role_files"])
    classes = cast("dict[str, str]", document["file_classes"])
    for role in sorted(listed):
        for name, letter in zip(listed[role], classes[role], strict=True):
            probes.append({"path": f"ansible/roles/{role}/{name}", "cls": CLASSES[letter]})
    outside_probes = [
        {"path": path, "cls": CLASSES[letter]}
        for path, letter in sorted(cast("dict[str, str]", document["outside_probes"]).items())
    ]
    pairs: list[dict[str, object]] = []
    rows = cast("list[list[object]]", document["pairs"])
    for index, (hostless, per_host, paths) in enumerate(rows):
        pairs.append(
            {
                "older": commits[index],
                "newer": commits[index + 1],
                "paths": paths,
                "hostless": CLASSES[str(hostless)],
                "hosts": {
                    host: CLASSES[letter] for host, letter in zip(hosts, str(per_host), strict=True)
                },
            }
        )
    return {
        "base": document["base"],
        "rules": document["rules"],
        "roles": sorted(cast("dict[str, str]", document["probes"])),
        "applied": document["applied"],
        "probes": probes,
        "links": document["links"],
        "outside_probes": outside_probes,
        "pairs": pairs,
    }


SAMPLE = decode(SAMPLE_PATH.read_text(encoding="utf-8"))
ROLES = frozenset(cast("list[str]", SAMPLE["roles"]))
APPLIED = cast("dict[str, list[str]]", SAMPLE["applied"])
PROBES = cast("list[dict[str, str]]", SAMPLE["probes"])
OUTSIDE_PROBES = cast("list[dict[str, str]]", SAMPLE["outside_probes"])
PAIRS = cast("list[dict[str, object]]", SAMPLE["pairs"])


def _applies(host: str, applied: dict[str, list[str]]) -> HostApplies:
    """Return a host that applies the roles it applied when the sample was recorded."""
    roles = frozenset(applied[host])
    return HostApplies(
        host,
        roles,
        {f"ansible/roles/{role}": "its directory" for role in sorted(roles)},
        "",
        applied_older=roles,
        applied_newer=roles,
        unresolved=(),
        whole_role_reads=False,
    )


def differences(rules: Rules, sample: dict[str, object] | None = None) -> list[str]:
    """Return one line per recorded class that ``rules`` reads differently.

    Each line names the path or the range, the host (or the host-less form), the class recorded
    and the class now. ``sample`` is a decoded sample, by default the committed one.
    """
    sample = SAMPLE if sample is None else sample
    roles_at_base = frozenset(cast("list[str]", sample["roles"]))
    applied = cast("dict[str, list[str]]", sample["applied"])
    found: list[str] = []
    for probe in cast("list[dict[str, str]]", sample["probes"]):
        now = verdict([probe["path"]], rules, roles_at_base).cls
        if now != probe["cls"]:
            found.append(f"{probe['path']}: recorded {probe['cls']}, now {now}")
    links = cast("dict[str, str]", sample["links"])
    outside = Outside(links=tuple(Link(path, target) for path, target in sorted(links.items())))
    for probe in cast("list[dict[str, str]]", sample["outside_probes"]):
        now = verdict([probe["path"]], rules, roles_at_base, outside).cls
        if now != probe["cls"]:
            found.append(f"{probe['path']}: recorded {probe['cls']}, now {now}")
    for pair in cast("list[dict[str, object]]", sample["pairs"]):
        paths = [str(path) for path in cast("list[str]", pair["paths"])]
        judged = verdict(paths, rules, roles_at_base)
        deciding = ", ".join(f.path for f in judged.findings if f.cls == judged.cls)[:300]
        name = f"{pair['older']}..{pair['newer']} ({deciding})"
        now = judged.cls
        if now != pair["hostless"]:
            found.append(f"{name} host-less: recorded {pair['hostless']}, now {now}")
        for host, recorded in cast("dict[str, str]", pair["hosts"]).items():
            judged_host = host_verdict(
                paths, rules, roles_at_base, NO_OUTSIDE, _applies(host, applied)
            )
            if judged_host.cls != recorded:
                found.append(f"{name} {host}: recorded {recorded}, now {judged_host.cls}")
    return found


def assert_no_decision_changed(rules: Rules, sample: dict[str, object] | None = None) -> None:
    """Assert that ``rules`` judges the whole recorded sample as it was recorded.

    Raises:
        AssertionError: a class differs; the message names the first differences.
    """
    changed = differences(rules, sample)
    if changed:
        message = f"{len(changed)} decisions changed, for example: " + "; ".join(changed[:8])
        raise AssertionError(message)


def _rules_with(never: dict[str, object]) -> Rules:
    return load_rules(LIST_TEXT, json.dumps(never))


def _never() -> dict[str, object]:
    document: dict[str, object] = json.loads(NEVER_TEXT)
    return document


class Sample(unittest.TestCase):
    def test_the_sample_covers_the_eight_hosts_and_two_hundred_and_fifty_ranges(self) -> None:
        self.assertEqual(
            ["app1", "appt1", "db1", "dbt1", "demo1", "edge1", "edget", "ops1"], sorted(APPLIED)
        )
        self.assertEqual(250, len(PAIRS))
        for pair in PAIRS:
            self.assertEqual(sorted(APPLIED), sorted(cast("dict[str, str]", pair["hosts"])))

    def test_the_sample_holds_every_class_so_a_change_in_any_one_shows(self) -> None:
        self.assertEqual(
            {"empty", "proof", "unprovable"}, {str(pair["hostless"]) for pair in PAIRS}
        )
        self.assertEqual({"empty", "proof", "unprovable"}, {probe["cls"] for probe in PROBES})

    def test_every_role_of_the_never_list_that_existed_is_probed(self) -> None:
        rules = load_rules(LIST_TEXT, NEVER_TEXT)
        probed = {probe["path"].split("/")[2] for probe in PROBES}
        self.assertEqual(set(), {role for role in rules.never_roles if role in ROLES} - probed)

    def test_the_sample_names_a_commit_of_this_repository(self) -> None:
        self.assertEqual(40, len(str(SAMPLE["base"])))
        self.assertIn(len(str(SAMPLE["rules"])), (40, len("checkout")))
        self.assertTrue((REPO_ROOT / "ansible" / "checks" / "return_never.json").is_file())


class Equality(unittest.TestCase):
    def test_the_never_list_reads_every_recorded_decision_as_it_was_recorded(self) -> None:
        assert_no_decision_changed(load_rules(LIST_TEXT, NEVER_TEXT))


class SabotageEquality(unittest.TestCase):
    """A relaxed entry, a dropped prefix and a new refusal each turn the check red."""

    def assert_red(self, never: dict[str, object], name: str) -> None:
        with self.assertRaises(AssertionError) as caught:
            assert_no_decision_changed(_rules_with(never))
        self.assertIn(name, str(caught.exception))

    def test_a_role_dropped_from_the_never_list_turns_it_red_naming_the_role(self) -> None:
        for role in ("ci_jump", "db1_stack", "host_look", "edge_stack", "monitoring_stack"):
            never = _never()
            roles = cast("dict[str, object]", never["roles"])
            del roles[role]
            with self.subTest(role=role):
                self.assert_red(never, role)

    def test_a_never_role_relaxed_to_guarded_with_everything_provable_turns_it_red(self) -> None:
        for role in ("pull_trigger", "host_baseline", "mx1_stack"):
            never = _never()
            roles = cast("dict[str, object]", never["roles"])
            roles[role] = {
                "class": "guarded",
                "kind": "store",
                "why": "a relaxed test entry",
                "provable": [{"glob": "**", "kind": "store", "why": "a relaxed test glob"}],
            }
            with self.subTest(role=role):
                self.assert_red(never, role)

    def test_a_never_role_relaxed_to_ordinary_turns_it_red(self) -> None:
        never = _never()
        roles = cast("dict[str, object]", never["roles"])
        roles["ci_jump"] = {
            "class": "ordinary",
            "kind": "key",
            "why": "a relaxed test entry",
            "never": [{"glob": "files/nothing", "kind": "key", "why": "a test glob"}],
        }
        self.assert_red(never, "ci_jump")

    def test_a_prefix_dropped_turns_it_red_naming_a_path_under_it(self) -> None:
        # ansible/trust/ and the pull_trigger file are also refused as "of no known kind" and as a
        # never role, so dropping their prefix changes no decision and cannot turn this red.
        for prefix, path in (
            (".github/", ".github/workflows"),
            ("ansible/playbooks/includes/require_signers.yml", "require_signers.yml"),
        ):
            never = _never()
            paths = cast("list[dict[str, str]]", never["paths"])
            never["paths"] = [entry for entry in paths if entry["prefix"] != prefix]
            with self.subTest(prefix=prefix):
                self.assert_red(never, path)

    def test_a_new_refusal_turns_it_red_too(self) -> None:
        never = _never()
        roles = cast("dict[str, object]", never["roles"])
        roles["website_app1"] = {"class": "never", "kind": "store", "why": "a new test refusal"}
        self.assert_red(never, "website_app1")

    def test_a_refused_file_made_provable_turns_it_red_naming_the_file(self) -> None:
        for role, relative in (
            ("host_baseline", "tasks/_ssh.yml"),
            ("ci_jump", "tasks/main.yml"),
            ("control_plane", "tasks/main.yml"),
            ("edge_stack", "tasks/main.yml"),
            ("pull_trigger", "tasks/main.yml"),
        ):
            never = _never()
            roles = cast("dict[str, dict[str, object]]", never["roles"])
            entry = roles[role]
            entry["class"] = "guarded"
            listed = cast("list[dict[str, str]]", entry.get("provable", []))
            entry["provable"] = [*listed, {"glob": relative, "kind": "inert", "why": "a test"}]
            with self.subTest(role=role, file=relative):
                self.assert_red(never, f"ansible/roles/{role}/{relative}")

    def test_a_file_put_back_after_review_made_provable_turns_it_red_naming_the_file(
        self,
    ) -> None:
        for role, relative in (
            ("host_baseline", "files/20auto-upgrades"),
            ("deploy_tooling", "library/deploy_tooling_chain.py"),
        ):
            never = _never()
            roles = cast("dict[str, dict[str, object]]", never["roles"])
            entry = roles[role]
            held = cast("list[dict[str, str]]", entry["never"])
            entry["never"] = [named for named in held if named["glob"] != relative]
            listed = cast("list[dict[str, str]]", entry["provable"])
            entry["provable"] = [*listed, {"glob": relative, "kind": "inert", "why": "a test"}]
            with self.subTest(role=role, file=relative):
                self.assert_red(never, f"ansible/roles/{role}/{relative}")

    def test_a_relaxed_file_made_refused_again_turns_it_red_naming_the_file(self) -> None:
        for role, relative in (
            ("deploy_tooling", "tasks/_watch.yml"),
            ("storage_gateway", "files/storage-gateway-probe.timer"),
            ("provisioning_controller_host", "handlers/main.yml"),
        ):
            never = _never()
            roles = cast("dict[str, dict[str, object]]", never["roles"])
            provable = cast("list[dict[str, str]]", roles[role]["provable"])
            roles[role]["provable"] = [named for named in provable if named["glob"] != relative]
            with self.subTest(role=role, file=relative):
                self.assert_red(never, f"ansible/roles/{role}/{relative}")

    def test_a_link_made_provable_turns_its_target_outside_ansible_red(self) -> None:
        never = _never()
        roles = cast("dict[str, dict[str, object]]", never["roles"])
        provable = cast("list[dict[str, str]]", roles["monitoring_stack"]["provable"])
        link = "files/monitoring.override.conf"
        roles["monitoring_stack"]["provable"] = [
            *provable,
            {"glob": link, "kind": "inert", "why": "a test"},
        ]
        found = differences(_rules_with(never))
        target = "hetzner/monitoring/systemd/monitoring.override.conf"
        self.assertTrue([line for line in found if line.startswith(f"{target}:")], found[:5])

    def test_the_real_never_list_is_green_for_the_same_assertion(self) -> None:
        assert_no_decision_changed(_rules_with(_never()))


if __name__ == "__main__":
    unittest.main()
