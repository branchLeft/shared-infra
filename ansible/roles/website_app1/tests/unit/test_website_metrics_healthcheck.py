"""Contract test of the host copy of the website compose file: the metrics service's healthcheck.

The image's HEALTHCHECK probes the app port. The metrics service does not serve that port, so the
host copy must disable the inherited check for that service, or it is marked unhealthy after start
and the deploy rolls back. The test reads the role's own files/compose.yml and needs no host and no
container. The website repository's deploy/compose.yml is not checked out in this repository's CI,
so the agreement with it is pinned by the same override it carries, not by a cross-repo read.
"""

import unittest
from pathlib import Path
from typing import cast

import yaml

ROLE = Path(__file__).resolve().parents[2]

Service = dict[str, object]


def load_services() -> dict[str, Service]:
    loaded = yaml.safe_load((ROLE / "files" / "compose.yml").read_text(encoding="utf-8"))
    document = cast(dict[str, object], loaded)
    return cast(dict[str, Service], document["services"])


class WebsiteMetricsHealthcheck(unittest.TestCase):
    def test_metrics_service_disables_the_inherited_healthcheck(self) -> None:
        metrics = load_services()["website-metrics"]
        self.assertEqual(
            metrics.get("healthcheck"),
            {"disable": True},
            "website-metrics must set healthcheck: disable: true, or the image's HEALTHCHECK on the "
            "app port marks it unhealthy and branchleft-compose@website fails",
        )

    def test_app_service_keeps_its_own_healthcheck(self) -> None:
        healthcheck = load_services()["website"].get("healthcheck")
        self.assertIsInstance(
            healthcheck,
            dict,
            "the website service must keep its own healthcheck; only the metrics service disables it",
        )


if __name__ == "__main__":
    unittest.main()
