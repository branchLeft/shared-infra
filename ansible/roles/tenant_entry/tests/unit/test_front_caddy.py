"""Unit tests for the pure front Caddyfile renderer.

The golden file is written by hand, not by the renderer, so a change to the renderer's output
fails here until the golden is changed on purpose. The upstream is the case that matters: a front
that proxies to the wrong port serves the wrong colour, and the golden catches that by byte.
"""

import json
import unittest
from pathlib import Path

import front_caddy as front

GOLDEN = Path(__file__).parent / "golden" / "front_caddy_18083_18081.Caddyfile"
# `caddy adapt` of GOLDEN, taken once in a no-network container and committed. The test reads it
# back so a change to what Caddy does with the text shows here without running Caddy.
ADAPTED = Path(__file__).parent / "golden" / "front_caddy_18083_18081.adapted.json"


class RenderTests(unittest.TestCase):
    def test_matches_golden_file(self) -> None:
        rendered = front.render_front_caddyfile(18083, 18081, "127.0.0.1")
        self.assertEqual(GOLDEN.read_text(encoding="utf-8"), rendered)

    def test_site_address_is_host_agnostic_and_binds_listen(self) -> None:
        # A site with a host in its address matches only that Host header, so the edge's
        # forwarded requests (the tenant's own Host) would reach nothing. The listen address goes
        # in a bind directive instead.
        rendered = front.render_front_caddyfile(18083, 18081, "10.0.0.5")
        self.assertTrue(rendered.startswith("http://:18083 {\n\tbind 10.0.0.5\n"))

    def test_adapted_config_listens_on_listen_and_front_port(self) -> None:
        adapted = json.loads(ADAPTED.read_text(encoding="utf-8"))
        server = adapted["apps"]["http"]["servers"]["srv0"]
        self.assertEqual(["127.0.0.1:18083"], server["listen"])

    def test_adapted_config_has_no_host_matcher(self) -> None:
        adapted = json.loads(ADAPTED.read_text(encoding="utf-8"))
        self.assertNotIn("match", json.dumps(adapted))

    def test_adapted_config_dials_live_colour(self) -> None:
        adapted = json.loads(ADAPTED.read_text(encoding="utf-8"))
        route = adapted["apps"]["http"]["servers"]["srv0"]["routes"][0]
        self.assertEqual(
            [{"dial": "127.0.0.1:18081"}],
            route["handle"][0]["upstreams"],
        )

    def test_upstream_is_the_live_colour_port(self) -> None:
        # Colour b on the claim's second port: the upstream follows the live port argument,
        # not the front port and not the other colour.
        rendered = front.render_front_caddyfile(18083, 18082, "127.0.0.1")
        self.assertIn("reverse_proxy 127.0.0.1:18082\n", rendered)
        self.assertNotIn("18083\n", rendered.split("reverse_proxy")[1])

    def test_refuses_front_equal_to_live(self) -> None:
        with self.assertRaises(front.FrontCaddyError):
            front.render_front_caddyfile(18081, 18081, "127.0.0.1")

    def test_refuses_port_out_of_range(self) -> None:
        with self.assertRaises(front.FrontCaddyError):
            front.render_front_caddyfile(0, 18081, "127.0.0.1")
        with self.assertRaises(front.FrontCaddyError):
            front.render_front_caddyfile(18083, 65536, "127.0.0.1")

    def test_refuses_bool_as_port(self) -> None:
        with self.assertRaises(front.FrontCaddyError):
            front.render_front_caddyfile(True, 18081, "127.0.0.1")

    def test_refuses_float_as_port_with_port_error(self) -> None:
        with self.assertRaises(front.PortOutOfRangeError):
            front.render_front_caddyfile(18083.5, 18081, "127.0.0.1")  # type: ignore[arg-type]
        with self.assertRaises(front.PortOutOfRangeError):
            front.render_front_caddyfile(18083, 18081.0, "127.0.0.1")  # type: ignore[arg-type]

    def test_refuses_string_as_port_with_port_error(self) -> None:
        with self.assertRaises(front.PortOutOfRangeError):
            front.render_front_caddyfile("18083", 18081, "127.0.0.1")  # type: ignore[arg-type]

    def test_refuses_non_ipv4_listen(self) -> None:
        with self.assertRaises(front.FrontCaddyError):
            front.render_front_caddyfile(18083, 18081, "localhost")
        with self.assertRaises(front.FrontCaddyError):
            front.render_front_caddyfile(18083, 18081, "127.0.0.1 {\n}")


if __name__ == "__main__":
    unittest.main()
