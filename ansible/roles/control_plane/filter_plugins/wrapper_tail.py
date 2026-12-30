"""Filter that makes the deploy wrapper's last lines safe for a public CI log.

The rescue of a failed start prints the last lines the deploy wrapper wrote, because the verdict
masks the host's own error text. The job log is public, so the filter fails closed: a line is
printed only when every whitespace-separated token has a known-safe shape (a plain word, a
hyphenated service or unit name, a number, or a full image digest). Every other line becomes
WITHHELD. Two further layers apply to a line that passes the shape check: a keyword list, and the
wrapper's own redactor (branchleft_deploy.redact_diagnostic_line), which must leave it unchanged.
The redactor is loaded from the wrapper in hetzner/provision, not copied here.

The withholding happens before the tail is taken, so a withheld line still counts toward the
twelve. Each printed line is cut to LINE_CHARS characters.

Any exception while filtering, including a wrapper file that cannot be loaded, makes the whole
filter return one WITHHELD line. It never raises, so a templating error cannot stop the rescue.

A line that matches a closed-vocabulary template (an exit code, or a compose unit's state for a
known stack) skips the token-shape check only; the keyword list and the redactor still apply. The
templates leave no free slot, so they carry no residual.

Accepted residuals, which the shape check lets through and the keywords and redactor do not catch:
a lower-case hyphenated token of up to four groups (a name like `abc-def-ghi-jkl`), and a run of
up to 12 digits (a number such as a short numeric ID). Neither has a secret's shape in practice.
"""

from __future__ import annotations

import functools
import importlib.util
import re
import sys
from collections.abc import Callable, Iterable
from pathlib import Path
from types import ModuleType

WRAPPER = Path(__file__).resolve().parents[4] / "hetzner" / "provision" / "branchleft_deploy.py"
TAIL_LINES = 12
LINE_CHARS = 200
WITHHELD = "<withheld>"


class WrapperLoadError(RuntimeError):
    """The deploy wrapper's file cannot be loaded, so its redactor is not available."""


# Second layer: a line that passes the shape check is still withheld when it names one of these.
KEYWORD_NAMES: tuple[str, ...] = (
    "pass",
    "secret",
    "token",
    "key",
    "credential",
    "cookie",
    "authoriz",
    "bearer",
    "jwt",
    "pw",
    "://",
)
KEYWORDS = re.compile("(?i)(" + "|".join(re.escape(name) for name in KEYWORD_NAMES) + ")")

_WORD = r"[A-Za-z]{1,20}"
_NAME = r"[a-z][a-z0-9]{0,19}(?:-[a-z0-9]{1,20}){1,3}"
_NUMBER = r"\d{1,12}(?:[.,:/]\d{1,12})*(?:s|ms|%)?"
_DIGEST = r"sha256:[0-9a-f]{64}"
_TOKEN = rf"\(?(?:{_WORD}|{_NAME}|{_NUMBER}|{_DIGEST})[.,:;!?)]{{0,3}}"
_PUNCTUATION = r"[-:;,.()]{1,3}"
_SAFE_LINE = re.compile(rf"(?:{_TOKEN}|{_PUNCTUATION})(?: (?:{_TOKEN}|{_PUNCTUATION}))*")

# Closed vocabulary. A line matching one of these whole-line templates skips the token-shape check,
# because every variable slot is either a bounded integer or drawn from a fixed list, so no slot can
# hold a secret. The stack names are the file stems of hetzner/provision/expected_services (a test
# holds the two equal). Each template still passes the keyword list and the redactor.
STACK_NAMES: frozenset[str] = frozenset({"control-plane", "edge", "edge-t", "monitoring", "nextcloud1"})
UNIT_STATES: tuple[str, ...] = ("active", "inactive", "failed", "activating", "deactivating", "reloading")
UNIT_SUBSTATES: tuple[str, ...] = (
    "running",
    "dead",
    "exited",
    "start",
    "stop",
    "auto-restart",
    "waiting",
)


def _alternation(words: Iterable[str]) -> str:
    return "|".join(re.escape(word) for word in sorted(words))


_CLOSED_LINES = (
    re.compile(r"exit (?:code|status) \d{1,3}"),
    re.compile(
        rf"branchleft-compose@(?:{_alternation(STACK_NAMES)})\.service: "
        rf"(?:{_alternation(UNIT_STATES)}) \((?:{_alternation(UNIT_SUBSTATES)})\)"
    ),
)


@functools.cache
def _redactor() -> Callable[[str], str]:
    """Return the wrapper's redact_diagnostic_line, loaded from its file once per process.

    Raises:
        WrapperLoadError: the wrapper file cannot be loaded. The rescue's print then fails, and
            its ignore_errors lets the rescue go on.
    """
    spec = importlib.util.spec_from_file_location("branchleft_deploy", WRAPPER)
    if spec is None or spec.loader is None:
        raise WrapperLoadError(WRAPPER)
    module: ModuleType = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(spec.name, module)
    spec.loader.exec_module(module)
    redact: Callable[[str], str] = module.redact_diagnostic_line
    return redact


def _printable(line: str) -> str:
    """Return the line if it is safe to print, WITHHELD otherwise."""
    if line.strip() == "":
        return ""
    closed = any(template.fullmatch(line) is not None for template in _CLOSED_LINES)
    if not closed and _SAFE_LINE.fullmatch(line) is None:
        return WITHHELD
    if KEYWORDS.search(line) is not None:
        return WITHHELD
    if _redactor()(line) != line:
        return WITHHELD
    return line[:LINE_CHARS]


def wrapper_tail_for_log(lines: Iterable[str]) -> str:
    """Return the last TAIL_LINES lines, each withheld unless safe, joined by newlines."""
    try:
        withheld = [_printable(line) for line in lines]
    except Exception:  # noqa: BLE001 - any failure must withhold the whole tail, never raise
        return WITHHELD
    return "\n".join(withheld[-TAIL_LINES:])


class FilterModule:
    """Registers the wrapper-tail filter with Ansible."""

    def filters(self) -> dict[str, object]:
        """Return the filters this module provides."""
        return {"wrapper_tail_for_log": wrapper_tail_for_log}
