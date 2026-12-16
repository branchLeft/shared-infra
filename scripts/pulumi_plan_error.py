#!/usr/bin/env python3
"""Show why a Pulumi plan failed: the masked first lines of each error diagnostic.

A plan job's `pulumi preview` writes its JSON to preview.json, so the engine's text never reaches
the log, and a failed step says only that it failed. This prints what a public log may carry: the
masking of pulumi_drift_verdict (redact, then summary_line) applied to the first lines of each error
diagnostic, at most MAX_LINES lines in all. Nothing else from the preview is printed.

Run by the plan job's step that follows a failed `pulumi preview`, then the job removes preview.json:
    python3 ../scripts/pulumi_plan_error.py preview.json "Preview the plan"
It always exits 0: the job has already failed, and this step only explains it.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from pulumi_drift_verdict import TOKEN_RUN, redact, summary_line

MAX_LINES = 10
MAX_LINES_PER_DIAGNOSTIC = 3
NO_READABLE_REASON = "the plan failed and gave no readable reason"


def masked_error_lines(preview: object) -> list[str]:
    """The masked first lines of each error diagnostic of a preview, at most MAX_LINES in all."""
    if not isinstance(preview, dict):
        return []
    diagnostics = preview.get("diagnostics")
    if not isinstance(diagnostics, list):
        return []
    lines: list[str] = []
    for diagnostic in diagnostics:
        if not isinstance(diagnostic, dict) or diagnostic.get("severity") != "error":
            continue
        message = redact(diagnostic.get("message"))
        if not isinstance(message, str):
            continue
        shown = 0
        for line in message.splitlines():
            if not line.strip():
                continue
            lines.append(TOKEN_RUN.sub("?", summary_line(line)))
            shown += 1
            if len(lines) == MAX_LINES or shown == MAX_LINES_PER_DIAGNOSTIC:
                break
        if len(lines) == MAX_LINES:
            break
    return lines


def read_preview(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: pulumi_plan_error.py PREVIEW_JSON STEP_NAME", file=sys.stderr)
        return 0
    step = argv[2]
    lines = masked_error_lines(read_preview(Path(argv[1])))
    if lines:
        report = ["Why the plan failed (error diagnostics, masked to their first lines):"]
        report.extend(f"  {line}" for line in lines)
    else:
        report = [f"Why the plan failed: {NO_READABLE_REASON} (step: {step})."]
    text = "\n".join(report)
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(f"## Plan failure\n\n```text\n{text}\n```\n\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
