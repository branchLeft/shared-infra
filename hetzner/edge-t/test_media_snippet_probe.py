"""Tests for media_snippet_probe.py: the probe site must import the snippet."""

from __future__ import annotations

import unittest

from media_snippet_probe import PROBE_SITE, probe_text


class ProbeTextTest(unittest.TestCase):
    def test_appends_a_site_that_imports_the_snippet(self) -> None:
        source = "(tenant_media) {\n\troute {\n\t}\n}\n\nimport sites/*.caddy\n"
        probed = probe_text(source)
        self.assertTrue(probed.startswith(source.rstrip("\n") + "\n"))
        self.assertIn(f"{PROBE_SITE} {{\n\timport tenant_media\n}}\n", probed)

    def test_refuses_a_file_without_the_snippet(self) -> None:
        with self.assertRaises(ValueError):
            probe_text("example.invalid {\n\trespond 200\n}\n")


if __name__ == "__main__":
    unittest.main()
