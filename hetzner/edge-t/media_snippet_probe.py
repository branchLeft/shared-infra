"""Write a copy of the edge-t Caddyfile with one site that imports the tenant media snippet.

Why: Caddy parses a snippet only when a site imports it. The rendered Caddyfile imports
the media sites through a glob that matches nothing in CI, so a broken directive inside
`(tenant_media)` would still report `Valid configuration`. The probe site makes Caddy
parse the snippet on every validation run.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROBE_SITE = "media-probe.example.invalid"
PROBE_BLOCK = f"\n{PROBE_SITE} {{\n\timport tenant_media\n}}\n"
SNIPPET_LINE = "(tenant_media) {"


def probe_text(caddyfile: str) -> str:
    """Return the Caddyfile with the probe site appended after its existing content."""
    if SNIPPET_LINE not in caddyfile:
        raise ValueError("the Caddyfile defines no tenant_media snippet to probe")
    return caddyfile.rstrip("\n") + "\n" + PROBE_BLOCK


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: media_snippet_probe.py SOURCE_CADDYFILE TARGET_CADDYFILE", file=sys.stderr)
        return 2
    source, target = Path(argv[1]), Path(argv[2])
    target.write_text(probe_text(source.read_text(encoding="utf-8")), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
