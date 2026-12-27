"""The picture check's stuck-hold alert exists, names its metric, and is wired in both
the render source and the checked-in rules file.

A hold is an upload the picture check accepted and kept unserved while its verdict is
pending. A hold that stops retrying (held_stuck > 0) needs an operator, and nothing paged
for it before this rule. The rule sets no threshold: any stuck hold fires it.
"""

import pathlib
import unittest

import yaml

MONITORING = pathlib.Path(__file__).resolve().parent
ALERTS = MONITORING / "stack" / "prometheus" / "alerts.yml"
RENDER = MONITORING / "render.ts"
ALERT_NAME = "ScannerHeldStuck"
METRIC = "scanning_storage_held_stuck"


def _find_rule(rules_file: pathlib.Path, name: str) -> dict:
    doc = yaml.safe_load(rules_file.read_text(encoding="utf-8"))
    for group in doc["groups"]:
        for rule in group.get("rules", []):
            if rule.get("alert") == name:
                return rule
    raise AssertionError(f"{name} is not in {rules_file.name}")


class ScannerHeldStuckAlertTest(unittest.TestCase):
    def test_checked_in_rules_file_has_the_rule(self) -> None:
        rule = _find_rule(ALERTS, ALERT_NAME)
        self.assertIn(METRIC, rule["expr"])
        self.assertRegex(rule["expr"], rf"{METRIC}\)?\s*>\s*0")

    def test_rule_is_warning_and_described(self) -> None:
        rule = _find_rule(ALERTS, ALERT_NAME)
        self.assertEqual(rule["labels"]["severity"], "warning")
        self.assertTrue(rule["annotations"]["summary"].strip())
        self.assertIn("retry", rule["annotations"]["description"])

    def test_render_source_carries_the_same_expression(self) -> None:
        source = RENDER.read_text(encoding="utf-8")
        self.assertIn(f"alert: {ALERT_NAME}", source)
        self.assertIn(METRIC, source)


if __name__ == "__main__":
    unittest.main()
