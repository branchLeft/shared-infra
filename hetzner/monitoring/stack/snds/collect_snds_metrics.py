#!/usr/bin/env python3
"""Writes Microsoft SNDS per-IP reputation as a node_exporter textfile.

Prometheus reads it through the existing `node` scrape target. Narrative: see collect_snds_metrics.md.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

REQUEST_TIMEOUT_SECONDS = 30

REPUTATION_FILENAME = "snds.prom"
HEALTH_FILENAME = "snds_collector_health.prom"
LINK_STATE_FILENAME = "snds-link-state.json"

VALID_STATUSES = frozenset({"green", "yellow", "red"})

# SNDS's "no rate computed" markers. Mapped to no series, never to 0.0: a computed
# zero and "not enough data" are different claims.
NO_RATE_TOKENS = frozenset({"", "none", "n/a", "-"})

REDACTED = "<redacted-snds-url>"


@dataclass(frozen=True)
class IpReputation:
    ip: str
    status: str | None
    complaint_rate: float | None
    volume: int | None


def redact(message: str, url: str) -> str:
    """Strips the data URL and its access key out of text bound for a log.

    Both the whole URL and each query-parameter value are replaced: they leak independently.
    """
    if not url:
        return message
    out = message.replace(url, REDACTED)
    try:
        query = urllib.parse.urlsplit(url).query
    except ValueError:
        return out

    # Both decoded and raw parameter values: a proxy echoing the request line
    # back carries the raw (percent-encoded) form.
    candidates: list[str] = []
    for _name, value in urllib.parse.parse_qsl(query, keep_blank_values=False):
        candidates.append(value)
    for raw_pair in query.split("&"):
        _, _, raw_value = raw_pair.partition("=")
        candidates.append(raw_value)

    # Short values are prose, not keys: replacing them would corrupt the message.
    for value in sorted(set(candidates), key=len, reverse=True):
        if len(value) >= 8:
            out = out.replace(value, REDACTED)
    return out


def _parse_complaint_rate(raw: str) -> float | None:
    """Blank means no computable rate (see NO_RATE_TOKENS). Unparseable text is absent, not an error.

    A trailing `%` is a percentage. One bad field must not drop the rest of the line.
    """
    token = raw.strip()
    if token.lower() in NO_RATE_TOKENS:
        return None
    # SNDS reports "< 0.1%" for a healthy IP. Keep the bound as the value so the
    # series stays present; the alert's own comparison decides.
    if token.startswith(("<", ">")):
        token = token[1:].strip()
    try:
        if token.endswith("%"):
            return float(token[:-1]) / 100.0
        return float(token)
    except ValueError:
        return None


def _parse_volume(raw: str) -> int | None:
    token = raw.strip()
    if not token:
        return None
    try:
        return int(float(token))
    except ValueError:
        return None


def _looks_like_a_header(first_field: str) -> bool:
    """Whether the feed's first row names its columns rather than carrying data.

    Matched by shape, not spelling: a non-address first field that reads as a column name is a header."""
    token = first_field.strip()
    if not token:
        return False
    try:
        ipaddress.ip_address(token)
    except ValueError:
        return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9 _-]*", token))
    return False


@dataclass(frozen=True)
class ParsedFeed:
    """What a parse found, including what it threw away.

    The discard count separates a quiet day from a feed this parser no longer understands.
    """

    records: list[IpReputation]
    data_lines: int
    skipped_lines: int

    @property
    def every_line_was_skipped(self) -> bool:
        return self.data_lines > 0 and self.skipped_lines == self.data_lines

    @property
    def yielded_nothing_the_alerts_can_read(self) -> bool:
        """Records parsed, but no record carries a status or a rate.

        Catches a column reorder that keeps each IP in field 0 but leaves the alert columns empty.
        Zero records is not this case: no rows at all is a quiet day."""
        return bool(self.records) and not any(
            r.status is not None or r.complaint_rate is not None for r in self.records
        )


def parse_snds_feed(text: str) -> ParsedFeed:
    """Parses SNDS's per-IP status feed into validated records.

    Tolerant of an optional header, ragged fields and per-line failures; bad lines go to stderr.
    The counts come back with the records so an all-skipped feed is not read as empty."""
    records: list[IpReputation] = []
    data_lines = 0
    skipped_lines = 0
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        fields = [f.strip() for f in line.split(",")]
        ip_field = fields[0]
        if not records and data_lines == 0 and _looks_like_a_header(ip_field):
            continue  # a header row, not data
        data_lines += 1

        try:
            ip = str(ipaddress.ip_address(ip_field))
        except ValueError:
            print(
                f"collect_snds_metrics: line {lineno}: {ip_field!r} is not a valid IP address, skipped",
                file=sys.stderr,
            )
            skipped_lines += 1
            continue

        status = fields[1].strip().lower() if len(fields) > 1 and fields[1].strip() else None
        if status is not None and status not in VALID_STATUSES:
            print(
                f"collect_snds_metrics: line {lineno}: unrecognised status {status!r} for {ip}, treated as absent",
                file=sys.stderr,
            )
            status = None

        complaint_rate = _parse_complaint_rate(fields[2]) if len(fields) > 2 else None
        volume = _parse_volume(fields[3]) if len(fields) > 3 else None

        records.append(IpReputation(ip=ip, status=status, complaint_rate=complaint_rate, volume=volume))

    return ParsedFeed(records=records, data_lines=data_lines, skipped_lines=skipped_lines)


def parse_snds_response(text: str) -> list[IpReputation]:
    """The records alone, for callers that do not need the discard counts."""
    return parse_snds_feed(text).records


def render_prometheus_text(records: list[IpReputation]) -> str:
    """Formats the node_exporter textfile. IPs and statuses arrive validated, so no escaping is needed."""
    lines = [
        "# HELP snds_complaint_rate Microsoft SNDS complaint rate for the sending IP, from its last daily snapshot (fraction 0-1). Absent when SNDS reported no computed rate.",
        "# TYPE snds_complaint_rate gauge",
    ]
    for r in records:
        if r.complaint_rate is not None:
            lines.append(f'snds_complaint_rate{{ip="{r.ip}"}} {r.complaint_rate}')

    lines += [
        "# HELP snds_message_volume Message volume Microsoft SNDS reported for the sending IP in its last daily snapshot.",
        "# TYPE snds_message_volume gauge",
    ]
    for r in records:
        if r.volume is not None:
            lines.append(f'snds_message_volume{{ip="{r.ip}"}} {r.volume}')

    lines += [
        "# HELP snds_reputation_status Microsoft SNDS filter-result status for the sending IP (1 on the row matching its last reported status; green/yellow/red).",
        "# TYPE snds_reputation_status gauge",
    ]
    for r in records:
        if r.status is not None:
            lines.append(f'snds_reputation_status{{ip="{r.ip}",status="{r.status}"}} 1')

    return "\n".join(lines) + "\n"


def render_health_text(
    now: float,
    succeeded: bool,
    link_first_seen: float | None,
    last_success: float | None = None,
    data_available: bool | None = None,
) -> str:
    """Health values, written even when the run failed (reputation values are not).

    The link-age gauge turns the 30-day expiry into a scheduled alert, not an outage.
    """
    lines = [
        "# HELP snds_collector_last_attempt_timestamp_seconds Unix time this collector last ran, whether or not the run succeeded.",
        "# TYPE snds_collector_last_attempt_timestamp_seconds gauge",
        f"snds_collector_last_attempt_timestamp_seconds {now}",
        "# HELP snds_collector_last_run_success Whether this collector's most recent run fetched and parsed SNDS data (1) or failed (0).",
        "# TYPE snds_collector_last_run_success gauge",
        f"snds_collector_last_run_success {1 if succeeded else 0}",
    ]
    if last_success is not None:
        lines += [
            "# HELP snds_collector_last_success_timestamp_seconds Unix time this collector last completed a run successfully, including a run on which SNDS reported no data.",
            "# TYPE snds_collector_last_success_timestamp_seconds gauge",
            f"snds_collector_last_success_timestamp_seconds {last_success}",
        ]
    if data_available is not None:
        lines += [
            "# HELP snds_data_available Whether SNDS returned reputation rows on the last successful run (1) or reported that it has none (0). Zero is the normal steady state for a sender below its reporting threshold, not a fault.",
            "# TYPE snds_data_available gauge",
            f"snds_data_available {1 if data_available else 0}",
        ]
    lines += [
        "# HELP snds_link_state_readable Whether this collector could persist the access link's first-seen time (1) or not (0). At 0 the link-age gauge below is absent and the expiry alert cannot fire.",
        "# TYPE snds_link_state_readable gauge",
        f"snds_link_state_readable {0 if link_first_seen is None else 1}",
    ]
    if link_first_seen is not None:
        lines += [
            "# HELP snds_access_link_first_seen_timestamp_seconds Unix time the SNDS automated-access URL currently in use was first seen by this collector. Microsoft expires each link 30 days after it is generated.",
            "# TYPE snds_access_link_first_seen_timestamp_seconds gauge",
            f"snds_access_link_first_seen_timestamp_seconds {link_first_seen}",
        ]
    return "\n".join(lines) + "\n"


def read_link_state(state_path: pathlib.Path, url: str, now: float) -> tuple[float | None, float | None]:
    """When the URL currently in `SNDS_DATA_URL` was first seen here.

    The state file stores a SHA-256 of the URL, never the URL, since the URL is a credential.
    An unreadable state file counts as a first sighting: the age restarts, so the alert is late, not early."""
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
    last_success: float | None = None
    try:
        state = json.loads(state_path.read_text())
        recorded = state.get("last_success")
        if isinstance(recorded, (int, float)):
            last_success = float(recorded)
        if state.get("url_sha256") == digest:
            first_seen = state.get("first_seen")
            if isinstance(first_seen, (int, float)):
                return float(first_seen), last_success
    except (OSError, ValueError, AttributeError):
        pass

    try:
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        tmp_path = state_path.with_suffix(state_path.suffix + ".tmp")
        tmp_path.write_text(
            json.dumps(
                {"url_sha256": digest, "first_seen": now, "last_success": last_success}
            )
        )
        tmp_path.chmod(0o600)
        os.replace(tmp_path, state_path)
    except OSError as exc:
        print(
            f"collect_snds_metrics: could not record the access link's first-seen time: {exc}",
            file=sys.stderr,
        )
        # A write that keeps failing restarts the age on every run, so the expiry
        # alert can never fire. The failure is published, not only logged.
        return None, last_success
    return now, last_success


class UnexpectedResponseShapeError(RuntimeError):
    """Raised when SNDS answers HTTP 200 with a non-CSV body, such as an HTML login page.

    Raised so `main` treats it as a fetch failure: no textfile write, no advanced timestamp.
    """


class MalformedDataUrlError(RuntimeError):
    """The configured URL is not a fetchable http(s) URL. Its remedy is a re-paste."""


def record_successful_run(state_path: pathlib.Path, at: float) -> None:
    """Stamps the last successful run into the state file, not the reputation textfile.

    A sender with no rows would otherwise never get the timestamp, and the stale alert would fire.
    """
    try:
        blob = json.loads(state_path.read_text())
        if not isinstance(blob, dict):
            blob = {}
    except (OSError, ValueError):
        blob = {}
    blob["last_success"] = at
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        tmp_path = state_path.with_suffix(state_path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(blob))
        tmp_path.chmod(0o600)
        os.replace(tmp_path, state_path)
    except OSError as exc:
        print(
            f"collect_snds_metrics: could not record this run's success: {exc}",
            file=sys.stderr,
        )


class NoDataAvailableError(RuntimeError):
    """SNDS answered 404: nothing to report, or an expired link. A normal outcome, not a failure.

    The link's age tells the two apart; a link near expiry is caught by SNDSAccessLinkExpiringSoon.
    """


class AccessLinkRejectedError(RuntimeError):
    """Raised for a 400: SNDS rejected the access key as malformed. Fixed by re-pasting the URL."""


_UNEXPECTED_CONTENT_TYPES = frozenset({"text/html", "application/xhtml+xml"})

# Documented on the SNDS portal's own automated-access page: 404 for a
# non-existent or expired key (and, ambiguously, for a day with no data), 400
# for a malformed one.
_ACCESS_KEY_STATUS_CODES = {
    400: (
        "HTTP 400 -- SNDS rejected the automated-access link as malformed. "
        "Regenerate it from the portal's automated-access page; a truncated "
        "paste into monitoring.env is the usual cause"
    ),
}


def _looks_like_markup(text: str) -> bool:
    """Fallback to the Content-Type check: sniffs for an HTML doctype or tag, which the CSV never has."""
    stripped = text.lstrip()
    return stripped[:15].lower().startswith(("<!doctype html", "<html"))


def fetch_snds_data(url: str, timeout: float = REQUEST_TIMEOUT_SECONDS) -> str:
    """The only network call in this module. The URL carries its own access key.
    An HTTP 200 with an HTML body is not the feed: see UnexpectedResponseShapeError.
    """
    # Checked before Request(), which would put the whole URL (a credential) in its error text.
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("http", "https"):
        raise MalformedDataUrlError(
            f"SNDS_DATA_URL does not start with http:// or https:// (scheme: "
            f"{scheme or 'none'!r}) -- it is probably a truncated paste; "
            "re-copy the whole URL from the portal's automated-access page"
        )

    try:
        request = urllib.request.Request(url)
        with urllib.request.urlopen(request, timeout=timeout) as response:
            content_type = response.headers.get_content_type()
            body = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        # `exc.msg` is server text: redact it, and `from None` keeps the request URL out of a traceback.
        detail = redact(str(exc.msg), url)
        if exc.code == 404:
            raise NoDataAvailableError(
                "HTTP 404 -- SNDS has no data to report. On a sender below "
                "its reporting threshold this is the normal steady state, "
                "not a fault. The same code also covers an expired or "
                "non-existent link, which Microsoft does not distinguish; "
                "the link's own age is what tells those apart, and "
                "SNDSAccessLinkExpiringSoon fires five days before an expiry "
                f"could be confused with quiet (server said: {detail})"
            ) from None
        explanation = _ACCESS_KEY_STATUS_CODES.get(exc.code)
        if explanation is not None:
            raise AccessLinkRejectedError(f"{explanation} (server said: {detail})") from None
        raise urllib.error.URLError(f"HTTP {exc.code} ({detail})") from None

    if content_type in _UNEXPECTED_CONTENT_TYPES or _looks_like_markup(body):
        raise UnexpectedResponseShapeError(
            f"expected the SNDS CSV/plain-text feed, got what looks like an "
            f"HTML page (Content-Type: {content_type!r}) -- a login, "
            "consent, or portal-side error page served as HTTP 200"
        )

    return body


def write_textfile_atomically(path: pathlib.Path, content: str) -> None:
    """Writes via a sibling temp file and os.replace, so node_exporter never reads a partial file."""
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(content)
    # Not a secret -- explicit 0644 rather than trusting root's umask, since
    # node-exporter reads this bind mount as its own container-side user
    # (65534), not as whoever wrote the file.
    tmp_path.chmod(0o644)
    os.replace(tmp_path, path)


@dataclass(frozen=True)
class RunOutcome:
    """Everything `main` needs to publish health, however `_collect` ended."""

    exit_code: int
    link_first_seen: float | None = None
    last_success: float | None = None
    data_available: bool | None = None


def _publish_health(output_dir: pathlib.Path, now: float, outcome: RunOutcome) -> None:
    """Best-effort: a failure to write health must not fail a run that fetched real data."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
        write_textfile_atomically(
            output_dir / HEALTH_FILENAME,
            render_health_text(
                now,
                outcome.exit_code == 0,
                outcome.link_first_seen,
                outcome.last_success,
                outcome.data_available,
            ),
        )
    except OSError as exc:
        print(f"collect_snds_metrics: could not write the health textfile: {exc}", file=sys.stderr)


def _collect(output_dir: pathlib.Path, now: float) -> RunOutcome:
    """One run's real work. Split from `main` so every exit path, including a raise, publishes health."""
    state_path = output_dir / LINK_STATE_FILENAME
    url = os.environ.get("SNDS_DATA_URL")
    if not url:
        print(
            "collect_snds_metrics: SNDS_DATA_URL is unset -- set it in "
            "/etc/branchleft/monitoring.env to the automated-access URL from "
            "the SNDS portal. Leaving any existing reputation output "
            "untouched.",
            file=sys.stderr,
        )
        return RunOutcome(exit_code=1)

    link_first_seen, last_success = read_link_state(state_path, url, now)

    try:
        raw = fetch_snds_data(url)
    except NoDataAvailableError as exc:
        # NOT a failure. SNDS publishes nothing for an IP below its reporting
        # threshold, so on a small sender this is the steady state and a
        # collector that paged about it would page for ever. The run did what
        # it was asked: it reached SNDS and got an answer.
        print(f"collect_snds_metrics: {redact(str(exc), url)}", file=sys.stderr)
        record_successful_run(state_path, now)
        return RunOutcome(
            exit_code=0,
            link_first_seen=link_first_seen,
            last_success=now,
            data_available=False,
        )
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        UnexpectedResponseShapeError,
        AccessLinkRejectedError,
        MalformedDataUrlError,
    ) as exc:
        print(f"collect_snds_metrics: fetch failed: {redact(str(exc), url)}", file=sys.stderr)
        return RunOutcome(
            exit_code=1, link_first_seen=link_first_seen, last_success=last_success
        )

    feed = parse_snds_feed(raw)

    # All rows skipped is not a quiet day: writing it would blank real values. Likely a column-order change.
    # A genuinely empty feed (no data lines) still succeeds.
    if feed.every_line_was_skipped:
        print(
            "collect_snds_metrics: every one of the "
            f"{feed.data_lines} data line(s) failed validation -- treating "
            "this as a failed run rather than as an empty reputation "
            "snapshot. The feed's shape has probably changed; the skipped-line "
            "warnings above name the first field that stopped parsing. "
            "Leaving the previous reputation output untouched.",
            file=sys.stderr,
        )
        return RunOutcome(
            exit_code=1, link_first_seen=link_first_seen, last_success=last_success
        )

    if feed.yielded_nothing_the_alerts_can_read:
        print(
            f"collect_snds_metrics: parsed {len(feed.records)} row(s), but not "
            "one carried a filter result or a complaint rate -- the two "
            "columns every reputation alert reads. Treating this as a failed "
            "run rather than publishing a snapshot that would read as a clean "
            "reputation. The column order has probably changed; compare a live "
            "response against the order RUNBOOK-monitoring.md's SNDS section "
            "documents. Leaving the previous reputation output untouched.",
            file=sys.stderr,
        )
        return RunOutcome(
            exit_code=1, link_first_seen=link_first_seen, last_success=last_success
        )

    output_path = output_dir / REPUTATION_FILENAME
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    write_textfile_atomically(output_path, render_prometheus_text(feed.records))
    record_successful_run(state_path, now)
    print(f"collect_snds_metrics: wrote {len(feed.records)} IP record(s) to {output_path}")
    return RunOutcome(
        exit_code=0,
        link_first_seen=link_first_seen,
        last_success=now,
        data_available=bool(feed.records),
    )


def main(argv: list[str]) -> int:
    del argv
    output_dir = pathlib.Path(
        os.environ.get("SNDS_OUTPUT_DIR", "/var/lib/branchleft/snds-exporter")
    )
    now = time.time()

    try:
        outcome = _collect(output_dir, now)
    except Exception as exc:
        # Broad and non-re-raising: the access key must stay out of the journal, and the
        # success gauge must not be left at a stale 1. Exception, not BaseException, so Ctrl-C still stops the run.
        print(
            "collect_snds_metrics: run failed with an unexpected "
            f"{type(exc).__name__}: "
            f"{redact(str(exc), os.environ.get('SNDS_DATA_URL') or '')}",
            file=sys.stderr,
        )
        _publish_health(output_dir, now, RunOutcome(exit_code=1))
        return 1

    _publish_health(output_dir, now, outcome)
    return outcome.exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
