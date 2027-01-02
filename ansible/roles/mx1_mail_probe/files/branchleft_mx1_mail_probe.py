#!/usr/bin/python3
"""Send one test message through mx1 and look for the earlier ones in a mailbox held outside mx1.

Each run does two things, in this order:

1. Look: log in to the outside mailbox (IMAP over TLS) and search for every pending probe by its
   Subject. A probe found there has arrived; its arrival time is the run's time, and it leaves the
   pending list.
2. Send: submit one new probe through mx1 (SMTP submission with STARTTLS) and add it to the pending
   list. Probes pending for more than 24 hours are dropped, so a dead probe cannot pile up.

The state file keeps the pending list and the last arrival, so a run that finds nothing new still
reports the last arrival it saw. The textfile it writes (one atomic replace) carries:

    branchleft_mx1_mail_probe_last_arrival_timestamp_seconds   (absent until one probe has arrived)
    branchleft_mx1_mail_probe_last_sent_timestamp_seconds
    branchleft_mx1_mail_probe_pending

Any failure raises before anything is written, so the files keep the values they had and the
arrival gauge goes stale, which the alert reads. Secrets are read from root-only password files at
run time: they are never in the config, the state, the textfile or the output. A failure prints
its reason only. Runs as root from a systemd timer, and does nothing until its config exists.
"""

from __future__ import annotations

import argparse
import enum
import imaplib
import json
import os
import re
import secrets
import smtplib
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from email.message import EmailMessage, Message
from pathlib import Path
from typing import Final, Protocol

DEFAULT_CONFIG: Final = "/etc/branchleft/mx1-mail-probe/config.json"
DEFAULT_STATE: Final = "/var/lib/branchleft/mx1-mail-probe/state.json"
DEFAULT_OUTPUT: Final = "/var/lib/branchleft/backup-worker-exporter/branchleft_mx1_mail_probe.prom"
SUBJECT_PREFIX: Final = "mx1 test message "
PENDING_KEEP_SECONDS: Final = 24 * 3600
PROBE_ID: Final = re.compile(r"[0-9a-f]{16}")
TIMEOUT_SECONDS: Final = 30
TEST_BODY: Final = "Automatic test message from the mail probe. No action is needed.\n"


class Reason(enum.Enum):
    """Why a run changed nothing. No text here holds a secret, an address or a server's answer."""

    CONFIG = "the probe config is missing or not valid"
    UNREADABLE_LOGIN_FILE = "a password file could not be read"
    STATE = "the probe state file is not valid"
    LOOK = "the outside mailbox could not be searched"
    SEND = "the test message could not be submitted through mx1"
    WRITE = "the output files could not be written"


class RefusedError(Exception):
    """A run that must change nothing, named by its reason."""

    def __init__(self, reason: Reason) -> None:
        super().__init__(reason.value)
        self.reason = reason


class SmtpLike(Protocol):
    def starttls(self) -> object: ...
    def login(self, user: str, password: str) -> object: ...
    def send_message(self, msg: Message[str, str]) -> object: ...
    def quit(self) -> object: ...


class ImapLike(Protocol):
    def login(self, user: str, password: str) -> object: ...
    def select(self, mailbox: str, readonly: bool) -> object: ...
    def search(self, charset: str | None, *criteria: str) -> tuple[str, list[bytes | None]]: ...
    def logout(self) -> object: ...


SmtpFactory = Callable[[str, int], SmtpLike]
ImapFactory = Callable[[str, int], ImapLike]


@dataclass(frozen=True)
class Config:
    submit_host: str
    submit_port: int
    submit_user: str
    submit_password_file: Path
    from_address: str
    to_address: str
    imap_host: str
    imap_port: int
    imap_user: str
    imap_password_file: Path
    mailbox: str


@dataclass(frozen=True)
class State:
    pending: dict[str, int]
    last_arrival: int | None
    last_sent: int | None


def _text(body: dict[str, object], key: str) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value:
        raise RefusedError(Reason.CONFIG)
    return value


def _port(body: dict[str, object], key: str) -> int:
    value = body.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 65536:
        raise RefusedError(Reason.CONFIG)
    return value


def parse_config(text: str) -> Config:
    """The config: one JSON object with every key below, all strings or ports.

    Raises:
        RefusedError: a refusal, named by its reason.
    """
    try:
        body = json.loads(text)
    except ValueError as error:
        raise RefusedError(Reason.CONFIG) from error
    if not isinstance(body, dict):
        raise RefusedError(Reason.CONFIG)
    return Config(
        submit_host=_text(body, "submit_host"),
        submit_port=_port(body, "submit_port"),
        submit_user=_text(body, "submit_user"),
        submit_password_file=Path(_text(body, "submit_password_file")),
        from_address=_text(body, "from_address"),
        to_address=_text(body, "to_address"),
        imap_host=_text(body, "imap_host"),
        imap_port=_port(body, "imap_port"),
        imap_user=_text(body, "imap_user"),
        imap_password_file=Path(_text(body, "imap_password_file")),
        mailbox=_text(body, "mailbox"),
    )


def load_config(path: Path) -> Config:
    """The config file. A missing file is a refusal: the probe does nothing until it exists.

    Raises:
        RefusedError: a refusal, named by its reason.
    """
    try:
        return parse_config(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise RefusedError(Reason.CONFIG) from error


def read_secret(path: Path) -> str:
    """One password file, stripped of its final newline. Never logged.

    Raises:
        RefusedError: a refusal, named by its reason.
    """
    try:
        value = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as error:
        raise RefusedError(Reason.UNREADABLE_LOGIN_FILE) from error
    if not value:
        raise RefusedError(Reason.UNREADABLE_LOGIN_FILE)
    return value


def empty_state() -> State:
    return State(pending={}, last_arrival=None, last_sent=None)


def parse_state(text: str) -> State:
    """The state file. A damaged one is refused, never silently reset: that would hide arrivals.

    Raises:
        RefusedError: a refusal, named by its reason.
    """
    try:
        body = json.loads(text)
    except ValueError as error:
        raise RefusedError(Reason.STATE) from error
    if not isinstance(body, dict):
        raise RefusedError(Reason.STATE)
    raw_pending = body.get("pending", {})
    if not isinstance(raw_pending, dict):
        raise RefusedError(Reason.STATE)
    pending: dict[str, int] = {}
    for probe_id, sent in raw_pending.items():
        if not isinstance(probe_id, str) or not PROBE_ID.fullmatch(probe_id):
            raise RefusedError(Reason.STATE)
        if isinstance(sent, bool) or not isinstance(sent, int) or sent < 0:
            raise RefusedError(Reason.STATE)
        pending[probe_id] = sent
    return State(
        pending=pending,
        last_arrival=_optional_time(body, "last_arrival"),
        last_sent=_optional_time(body, "last_sent"),
    )


def _optional_time(body: dict[str, object], key: str) -> int | None:
    value = body.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RefusedError(Reason.STATE)
    return value


def load_state(path: Path) -> State:
    """The state file; a file that does not exist yet is a first run with nothing pending.

    Raises:
        RefusedError: a refusal, named by its reason.
    """
    if not path.exists():
        return empty_state()
    try:
        return parse_state(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise RefusedError(Reason.STATE) from error


def state_json(state: State) -> str:
    body: dict[str, object] = {
        "pending": state.pending,
        "last_arrival": state.last_arrival,
        "last_sent": state.last_sent,
    }
    return json.dumps(body, sort_keys=True) + "\n"


def look(config: Config, state: State, imap_factory: ImapFactory, password: str) -> list[str]:
    """Search the outside mailbox for each pending probe; return the ids that have arrived.

    Raises:
        RefusedError: a refusal, named by its reason.
    """
    arrived: list[str] = []
    if not state.pending:
        return arrived
    try:
        imap = imap_factory(config.imap_host, config.imap_port)
    except (OSError, imaplib.IMAP4.error) as error:
        raise RefusedError(Reason.LOOK) from error
    try:
        imap.login(config.imap_user, password)
        imap.select(config.mailbox, readonly=True)
        for probe_id in sorted(state.pending):
            status, data = imap.search(None, "HEADER", "Subject", f'"{SUBJECT_PREFIX}{probe_id}"')
            if status != "OK":
                raise RefusedError(Reason.LOOK)
            if data and data[0] and data[0].split():
                arrived.append(probe_id)
    except (OSError, imaplib.IMAP4.error) as error:
        raise RefusedError(Reason.LOOK) from error
    finally:
        _close(imap.logout)
    return arrived


def _close(closer: Callable[[], object]) -> None:
    try:
        closer()
    except (OSError, smtplib.SMTPException, imaplib.IMAP4.error):
        pass


def send(config: Config, probe_id: str, smtp_factory: SmtpFactory, password: str) -> None:
    """Submit one probe through mx1: STARTTLS, then authenticated submission.

    Raises:
        RefusedError: a refusal, named by its reason.
    """
    message = EmailMessage()
    message["From"] = config.from_address
    message["To"] = config.to_address
    message["Subject"] = f"{SUBJECT_PREFIX}{probe_id}"
    message.set_content(TEST_BODY)
    try:
        smtp = smtp_factory(config.submit_host, config.submit_port)
    except (OSError, smtplib.SMTPException) as error:
        raise RefusedError(Reason.SEND) from error
    try:
        smtp.starttls()
        smtp.login(config.submit_user, password)
        smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        raise RefusedError(Reason.SEND) from error
    finally:
        _close(smtp.quit)


def advance(state: State, arrived: list[str], sent_id: str | None, now: int) -> State:
    """The state after a run: arrivals leave pending, expired probes go, a new one joins."""
    pending = {
        probe_id: sent
        for probe_id, sent in state.pending.items()
        if probe_id not in arrived and now - sent <= PENDING_KEEP_SECONDS
    }
    last_arrival = state.last_arrival
    if arrived:
        last_arrival = now
    last_sent = state.last_sent
    if sent_id is not None:
        pending[sent_id] = now
        last_sent = now
    return State(pending=pending, last_arrival=last_arrival, last_sent=last_sent)


def render(state: State) -> str:
    """The textfile body. The arrival gauge is left out, never 0, until a probe has arrived."""
    lines = [
        "# HELP branchleft_mx1_mail_probe_last_arrival_timestamp_seconds Unix time a test message "
        "sent through mx1 was last seen in the outside mailbox.",
        "# TYPE branchleft_mx1_mail_probe_last_arrival_timestamp_seconds gauge",
    ]
    if state.last_arrival is not None:
        lines.append(
            f"branchleft_mx1_mail_probe_last_arrival_timestamp_seconds {state.last_arrival}"
        )
    lines += [
        "# HELP branchleft_mx1_mail_probe_last_sent_timestamp_seconds Unix time the last test "
        "message was submitted through mx1.",
        "# TYPE branchleft_mx1_mail_probe_last_sent_timestamp_seconds gauge",
    ]
    if state.last_sent is not None:
        lines.append(f"branchleft_mx1_mail_probe_last_sent_timestamp_seconds {state.last_sent}")
    lines += [
        "# HELP branchleft_mx1_mail_probe_pending Test messages sent through mx1 and not yet seen.",
        "# TYPE branchleft_mx1_mail_probe_pending gauge",
        f"branchleft_mx1_mail_probe_pending {len(state.pending)}",
    ]
    return "\n".join(lines) + "\n"


def atomic_write(path: Path, text: str) -> None:
    """Replace one file in one step, so a reader sees the old text or the new, never half.

    Raises:
        RefusedError: a refusal, named by its reason.
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.chmod(temp_name, 0o644)
        os.replace(temp_name, path)
    except OSError as error:
        raise RefusedError(Reason.WRITE) from error


def run_once(
    config: Config,
    state: State,
    now: int,
    smtp_factory: SmtpFactory,
    imap_factory: ImapFactory,
    submit_password: str,
    look_password: str,
    new_id: str,
) -> State:
    """One run: look, then send, then return the state to write. Refuses before any write."""
    arrived = look(config, state, imap_factory, look_password)
    send(config, new_id, smtp_factory, submit_password)
    return advance(state, arrived, new_id, now)


def parse_arguments(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Send and look for one mx1 test message.")
    parser.add_argument("--config", type=Path, default=Path(DEFAULT_CONFIG))
    parser.add_argument("--state", type=Path, default=Path(DEFAULT_STATE))
    parser.add_argument("--output", type=Path, default=Path(DEFAULT_OUTPUT))
    return parser.parse_args(list(argv))


def smtp_connect(host: str, port: int) -> SmtpLike:
    return smtplib.SMTP(host, port, timeout=TIMEOUT_SECONDS)


def imap_connect(host: str, port: int) -> ImapLike:
    return imaplib.IMAP4_SSL(host, port, timeout=TIMEOUT_SECONDS)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    try:
        config = load_config(arguments.config)
        state = load_state(arguments.state)
        submit_password = read_secret(config.submit_password_file)
        look_password = read_secret(config.imap_password_file)
        now = int(time.time())
        new_state = run_once(
            config,
            state,
            now,
            smtp_connect,
            imap_connect,
            submit_password,
            look_password,
            secrets.token_hex(8),
        )
        atomic_write(arguments.state, state_json(new_state))
        atomic_write(arguments.output, render(new_state))
    except RefusedError as refused:
        print(f"branchleft-mx1-mail-probe: refused: {refused.reason.value}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
