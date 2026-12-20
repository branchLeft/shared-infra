"""The Ghost site's smaller request-body caps, read from the committed Caddyfile.

The site-wide ceiling stays as it was. Two narrower caps apply on top of it: one on the
members API and one on the Admin API's JSON routes. The Admin API's upload routes and the
content import are exempt from the narrower cap. The renderer (`render.ts`,
`ghostBodyCapMatchers` and `ghostBodyCapDirectives`) must emit the same text.
"""

import os
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CADDYFILE = Path(os.environ.get("CADDYFILE", HERE / "stack" / "caddy" / "Caddyfile"))

UPLOAD_EXEMPTIONS = [
    "/ghost/api/admin/images/upload*",
    "/ghost/api/admin/media/upload*",
    "/ghost/api/admin/files/upload*",
    "/ghost/api/admin/themes/upload*",
    "/ghost/api/admin/members/upload*",
    "/ghost/api/admin/db*",
]


def blog_block(text: str) -> str:
    """The text of the top-level block whose address line is `blog.branchleft.co.uk {`."""
    lines = text.splitlines()
    start = lines.index("blog.branchleft.co.uk {")
    for end in range(start + 1, len(lines)):
        if lines[end] == "}":
            return "\n".join(lines[start : end + 1])
    raise AssertionError("blog block has no closing brace")


class GhostBodyCaps(unittest.TestCase):
    def setUp(self) -> None:
        self.block = blog_block(CADDYFILE.read_text(encoding="utf-8"))

    def test_site_wide_ceiling_is_unchanged(self) -> None:
        self.assertIn("request_body {\n\t\t\tmax_size 64MiB\n\t\t}", self.block)

    def test_members_api_has_a_one_mebibyte_cap(self) -> None:
        self.assertIn("\t@members_body {\n\t\tpath /members/*\n\t}", self.block)
        self.assertIn("request_body @members_body {\n\t\t\tmax_size 1MiB\n\t\t}", self.block)

    def test_admin_json_has_an_eight_mebibyte_cap_with_upload_exemptions(self) -> None:
        matcher = re.search(r"\t@admin_json_body \{\n\t\tpath /ghost/api/\*\n\t\tnot path (.+)\n\t\}", self.block)
        self.assertIsNotNone(matcher, "the @admin_json_body matcher is missing")
        exempt = matcher.group(1).split()
        for path in UPLOAD_EXEMPTIONS:
            self.assertIn(path, exempt)
        self.assertIn("request_body @admin_json_body {\n\t\t\tmax_size 8MiB\n\t\t}", self.block)

    def test_renderer_emits_the_same_caps(self) -> None:
        render = (HERE / "render.ts").read_text(encoding="utf-8")
        self.assertIn("const GHOST_MEMBERS_BODY_MAX = '1MiB';", render)
        self.assertIn("const GHOST_ADMIN_JSON_BODY_MAX = '8MiB';", render)
        for path in UPLOAD_EXEMPTIONS:
            self.assertIn(f"'{path}'", render)


if __name__ == "__main__":
    unittest.main()
