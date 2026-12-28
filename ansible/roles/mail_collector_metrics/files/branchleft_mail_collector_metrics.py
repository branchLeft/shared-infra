#!/usr/bin/python3
"""Copy the mail collector's Sweego readings into a node_exporter textfile, or record the failure.

Reads GET /metrics from the collector on 127.0.0.1 and copies ONLY these four names, each with one
plain finite number as its value:

    mail_collector_sweego_account_cap_reached
    mail_collector_sweego_newsletters_waiting
    mail_collector_sweego_newsletters_oldest_wait_seconds
    mail_collector_sweego_reading_timestamp_seconds

Any other line in the answer is dropped and the reading counts as failed. So does a 404, a
redirect, a non-200 status, an answer over 4 KiB, a timeout, a repeated name, a missing timestamp
or a value that is not a plain finite number. A failed reading writes its own gauge at 0 and none
of the four names, so a stale value never reads as a current one. The reader always writes two
gauges of its own:

    branchleft_mail_collector_reader_ok 1|0
    branchleft_mail_collector_reader_timestamp_seconds <epoch seconds of this attempt>

The file is replaced in one rename. The program runs from a systemd timer, and only when the
owner's switch turns that timer on. Its refusal messages name the rule, never a value."""

from __future__ import annotations

import argparse
import enum
import math
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import NoReturn

DEFAULT_PORT = 8080
PORT_RULE = "the port is a whole number from 1 to 65535"
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_OUTPUT = "/var/lib/branchleft/backup-worker-exporter/branchleft_mail_collector.prom"
# A reading is four short lines. A larger answer is not the collector's and is refused unread.
MAX_ANSWER_BYTES = 4096

COPIED_NAMES: tuple[str, ...] = (
    "mail_collector_sweego_account_cap_reached",
    "mail_collector_sweego_newsletters_waiting",
    "mail_collector_sweego_newsletters_oldest_wait_seconds",
    "mail_collector_sweego_reading_timestamp_seconds",
)
TIMESTAMP_NAME = "mail_collector_sweego_reading_timestamp_seconds"
READER_OK = "branchleft_mail_collector_reader_ok"
READER_TIMESTAMP_TYPE_LINE = "# TYPE branchleft_mail_collector_reader_timestamp_seconds gauge"
READER_OK_TYPE_LINE = "# TYPE branchleft_mail_collector_reader_ok gauge"
# The TYPE line of each copied name, written out in full. The monitoring stack's metric crosscheck
# reads these literal declarations to learn which names this reader emits.
COPIED_TYPE_LINES: dict[str, str] = {
    "mail_collector_sweego_account_cap_reached": (
        "# TYPE mail_collector_sweego_account_cap_reached gauge"
    ),
    "mail_collector_sweego_newsletters_waiting": (
        "# TYPE mail_collector_sweego_newsletters_waiting gauge"
    ),
    "mail_collector_sweego_newsletters_oldest_wait_seconds": (
        "# TYPE mail_collector_sweego_newsletters_oldest_wait_seconds gauge"
    ),
    "mail_collector_sweego_reading_timestamp_seconds": (
        "# TYPE mail_collector_sweego_reading_timestamp_seconds gauge"
    ),
}
READER_TIMESTAMP = "branchleft_mail_collector_reader_timestamp_seconds"

# One sample line: a name with no labels, one space, a plain decimal number. No exponent, no sign
# other than a leading minus, so nan and inf never match.
SAMPLE_LINE = re.compile(r"\A(?P<name>[a-z_]+) (?P<value>-?[0-9]+(?:[.][0-9]+)?)\Z")
# The collector's own HELP and TYPE lines for a copied name are accepted and dropped.
COMMENT_LINE = re.compile(r"\A# (?:HELP|TYPE) (?P<name>[a-z_]+)(?: .*)?\Z")


class Reason(enum.Enum):
    """Why a reading failed. Each message names the rule and never the value."""

    UNREACHABLE = "the collector did not answer on its loopback port in time"
    REDIRECTED_OR_STATUS = "the collector did not answer 200 OK, or answered a redirect"
    TOO_LARGE = "the answer is larger than a reading can be"
    NOT_TEXT = "the answer is not UTF-8 text"
    UNKNOWN_LINE = "the answer holds a line that is not one of the four names"
    NOT_A_NUMBER = "a value is not a plain finite number"
    REPEATED = "a name appears more than once"
    NO_TIMESTAMP = "the reading has no timestamp"


class ReadingError(ValueError):
    """A reading that must not be copied. The reason says which rule refused it."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: the collector answers on the address asked, or not at all."""

    def redirect_request(
        self, req: object, fp: object, code: int, msg: str, headers: object, newurl: str
    ) -> None:
        return None


def url_for(port: int) -> str:
    """The one address the reader dials: the collector's own loopback port, /metrics."""
    return f"http://127.0.0.1:{port}/metrics"


def fetch(url: str, timeout: float) -> str:
    """Return the answer's text, bounded in size and time.

    Raises:
        ReadingError: the collector did not answer 200 in time with a bounded text answer.
    """
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(url, timeout=timeout) as response:
            if response.status != 200:
                raise ReadingError(Reason.REDIRECTED_OR_STATUS)
            body = response.read(MAX_ANSWER_BYTES + 1)
    except urllib.error.HTTPError as error:
        # A 404 is an older collector without /metrics. With the switch on, that is a failure.
        raise ReadingError(Reason.REDIRECTED_OR_STATUS) from error
    except (urllib.error.URLError, OSError) as error:
        raise ReadingError(Reason.UNREACHABLE) from error
    if len(body) > MAX_ANSWER_BYTES:
        raise ReadingError(Reason.TOO_LARGE)
    try:
        text: str = body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ReadingError(Reason.NOT_TEXT) from error
    else:
        return text


def parse(text: str) -> dict[str, str]:
    """Return the four copied names and their values as the collector wrote them.

    Raises:
        ReadingError: a line is not one of the four names, a value is not a plain finite number,
            a name repeats, or the timestamp is missing.
    """
    values: dict[str, str] = {}
    for line in text.splitlines():
        comment = COMMENT_LINE.match(line)
        if comment is not None:
            if comment.group("name") not in COPIED_NAMES:
                raise ReadingError(Reason.UNKNOWN_LINE)
            continue
        sample = SAMPLE_LINE.match(line)
        if sample is None or sample.group("name") not in COPIED_NAMES:
            raise ReadingError(Reason.UNKNOWN_LINE)
        name = sample.group("name")
        value = sample.group("value")
        if not math.isfinite(float(value)):
            raise ReadingError(Reason.NOT_A_NUMBER)
        if name in values:
            raise ReadingError(Reason.REPEATED)
        values[name] = value
    if TIMESTAMP_NAME not in values:
        raise ReadingError(Reason.NO_TIMESTAMP)
    return values


def render_ok(values: dict[str, str], now: int) -> str:
    """The textfile after a good reading: the four names in order, then the reader's gauges."""
    lines: list[str] = []
    for name in COPIED_NAMES:
        if name in values:
            lines.append(f"# HELP {name} Copied from the mail collector's own /metrics.")
            lines.append(COPIED_TYPE_LINES[name])
            lines.append(f"{name} {values[name]}")
    lines.extend(_reader_gauges(1, now))
    return "\n".join(lines) + "\n"


def render_failed(now: int) -> str:
    """The textfile after a failed reading: the reader's gauges at 0, and none of the four names."""
    return "\n".join(_reader_gauges(0, now)) + "\n"


def _reader_gauges(ok: int, now: int) -> list[str]:
    return [
        f"# HELP {READER_OK} 1 when the last reading was copied, 0 when it failed.",
        READER_OK_TYPE_LINE,
        f"{READER_OK} {ok}",
        f"# HELP {READER_TIMESTAMP} Epoch seconds of the last attempt to read the mail collector.",
        READER_TIMESTAMP_TYPE_LINE,
        f"{READER_TIMESTAMP} {now}",
    ]


def write_atomically(path: Path, text: str) -> None:
    """Replace path with text in one rename, so a scrape never reads a partial file.

    The temporary file lives in the destination's own directory, so the rename stays on one
    filesystem, and its mode is set before the rename.
    """
    handle_fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".branchleft-mail-collector-")
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            os.fchmod(handle.fileno(), 0o644)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def port_number(text: str) -> int:
    """Parse a TCP port from 1 to 65535, or refuse it."""
    if not text.isdecimal():
        _refuse_port()
    value = int(text)
    if not 1 <= value <= 65535:
        _refuse_port()
    return value


def _refuse_port() -> NoReturn:
    raise argparse.ArgumentTypeError(PORT_RULE)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    parser.add_argument("--port", type=port_number, default=DEFAULT_PORT)
    parser.add_argument("--output", type=Path, default=Path(DEFAULT_OUTPUT))
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    args = parser.parse_args(argv)
    now = int(time.time())
    try:
        values = parse(fetch(url_for(args.port), args.timeout))
        body = render_ok(values, now)
        status = 0
    except ReadingError as error:
        body = render_failed(now)
        print(f"mail collector reading refused: {error.reason.value}", file=sys.stderr)
        status = 1
    write_atomically(args.output, body)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
