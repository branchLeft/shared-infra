"""The hash-source gauge is on when either switch is on, and off when both are off.

The switches are safety_service_local_answer_enabled (the local answer, which carries the gauge
in its block) and safety_service_hash_source_gauge (the gauge alone). The template is read from
the file, never a copy. Each case renders config.json.j2 with only the variables the gauge reads.
"""

import json
import unittest
from pathlib import Path
from typing import cast

import jinja2

ROLE = Path(__file__).resolve().parents[2]
CONFIG_TEMPLATE = ROLE / "templates" / "config.json.j2"


def render(local: bool, gauge: bool) -> dict[str, object]:
    """Render the configuration with the two switches set, and return it parsed."""
    env = jinja2.Environment(undefined=jinja2.Undefined, autoescape=False)
    env.filters["bool"] = lambda value: value is True or str(value).lower() in ("true", "yes", "1")
    env.filters["int"] = lambda value: int(value) if str(value).isdigit() else 0
    env.filters["to_nice_json"] = lambda value: json.dumps(value, indent=2, default=str)
    template = env.from_string(CONFIG_TEMPLATE.read_text(encoding="utf-8"))
    rendered = template.render(
        safety_service_local_answer_enabled=local,
        safety_service_hash_source_gauge=gauge,
        safety_service_hosts=[],
        safety_service_gauge_file="/var/lib/branchleft/safety-exporter/gauge.prom",
        safety_service_local_gauge_failures=3,
    )
    return cast("dict[str, object]", json.loads(rendered))


class GaugeSwitchTests(unittest.TestCase):
    """Each switch alone turns the gauge on; both off leaves it off."""

    def test_gauge_switch_alone_turns_the_gauge_on(self) -> None:
        config = render(local=False, gauge=True)
        self.assertEqual(
            config.get("hashSourceGauge"),
            {"textfile": "/var/lib/branchleft/safety-exporter/gauge.prom"},
        )
        self.assertNotIn("localAnswer", config)

    def test_local_answer_switch_alone_turns_the_gauge_on(self) -> None:
        config = render(local=True, gauge=False)
        gauge = cast("dict[str, object]", config.get("hashSourceGauge"))
        self.assertEqual(gauge.get("textfile"), "/var/lib/branchleft/safety-exporter/gauge.prom")
        self.assertEqual(gauge.get("failuresBeforeDown"), 3)
        self.assertIn("localAnswer", config)

    def test_both_switches_off_leave_the_gauge_off(self) -> None:
        config = render(local=False, gauge=False)
        self.assertNotIn("hashSourceGauge", config)


if __name__ == "__main__":
    unittest.main()
