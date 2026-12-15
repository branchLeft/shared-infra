"""Unit tests for the pure front Caddyfile renderer.

The golden file is written by hand, not by the renderer, so a change to the renderer's output
fails here until the golden is changed on purpose. The upstream is the case that matters: a front
that proxies to the wrong port serves the wrong colour, and the golden catches that by byte.
"""

import unittest
from pathlib import Path

import front_caddy as front

GOLDEN = Path(__file__).parent / "golden" / "front_caddy_18083_18081.Caddyfile"


class RenderTests(unittest.TestCase):
    def test_matches_golden_file(self) -> None:
        rendered = front.render_front_caddyfile(18083, 18081, "127.0.0.1")
        self.assertEqual(GOLDEN.read_text(encoding="utf-8"), rendered)

    def test_upstream_is_the_live_colour_port(self) -> None:
        # Colour b on the claim's second port: the upstream follows the live port argument,
        # not the front port and not the other colour.
        rendered = front.render_front_caddyfile(18083, 18082, "127.0.0.1")
        self.assertIn("reverse_proxy 127.0.0.1:18082\n", rendered)
        self.assertNotIn("18083\n", rendered.split("reverse_proxy")[1])

    def test_front_listens_on_front_port(self) -> None:
        rendered = front.render_front_caddyfile(18083, 18081, "10.0.0.5")
        self.assertTrue(rendered.startswith("http://10.0.0.5:18083 {\n"))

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

    def test_refuses_non_ipv4_listen(self) -> None:
        with self.assertRaises(front.FrontCaddyError):
            front.render_front_caddyfile(18083, 18081, "localhost")
        with self.assertRaises(front.FrontCaddyError):
            front.render_front_caddyfile(18083, 18081, "127.0.0.1 {\n}")


if __name__ == "__main__":
    unittest.main()
