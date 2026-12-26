#!/usr/bin/env python3
"""Proves the collector's sender scope on the live server: one SMTP session,
one sender it must accept, one it must refuse.
Why one session, and what each outcome means: provision_collector_submission_credential.md.
"""
from __future__ import annotations

import os
import smtplib
import ssl
import sys
import uuid
from email.message import EmailMessage

import provision_collector_submission_credential as collector

SMTP_HOST = os.environ.get("STALWART_HOSTNAME", "mx1.branchleft.co.uk")
SMTP_PORT = 587

# A local mailbox with no forwarding script, so the accepted message never
# leaves this host and costs no sending reputation.
RECIPIENT = f"rob@{collector.MAIN_DOMAIN}"

# One sender per name the rule must accept: a collector domain, and a name under the parent.
ACCEPT_SENDERS = (
    f"scope-check-accept@{collector.COLLECTOR_SENDING_DOMAINS[0]}",
    f"scope-check-accept@scope-check.{collector.COLLECTOR_PARENT_DOMAIN}",
)
# Names the rule must refuse: the main domain, the platform domain, and two look-alikes of the
# parent. The `x` one passes only if the rule's suffix has lost its leading dot.
REFUSE_DOMAINS = (
    collector.MAIN_DOMAIN,
    collector.PLATFORM_DOMAIN,
    f"{collector.COLLECTOR_PARENT_DOMAIN}.invalid",
    f"x{collector.COLLECTOR_PARENT_DOMAIN}",
)
REFUSE_SENDERS = tuple(f"scope-check-refuse@{domain}" for domain in REFUSE_DOMAINS)


def verdict(accepts: list[tuple[int, int, int]], refuses: list[int]) -> tuple[bool, str]:
    """PASS only when every accept step got 250 and every refused MAIL FROM got
    a permanent 5xx. A 4xx is a deferral, not a refusal, and does not pass."""
    if not all(mail == 250 and rcpt == 250 and data == 250 for mail, rcpt, data in accepts):
        return False, "FAIL: an in-scope sender was not accepted (the control failed; the refusal proves nothing)"
    if not all(500 <= code <= 599 for code in refuses):
        return False, f"FAIL: an out-of-scope sender was NOT refused (got {refuses}) -- the scope is open"
    return True, "PASS: in-scope senders accepted, out-of-scope senders refused"


def _message(sender: str, nonce: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = RECIPIENT
    message["Subject"] = f"Collector sender-scope check {nonce}"
    message.set_content(f"Accepted by the collector's sender scope. Check id {nonce}.\n")
    return message


def _reply(code: int, text: bytes) -> str:
    return f"{code} {text.decode(errors='replace')}"


def _in_accept_scope(domain: str) -> bool:
    return domain in collector.COLLECTOR_SENDING_DOMAINS or domain.endswith(
        "." + collector.COLLECTOR_PARENT_DOMAIN
    ) or domain == collector.COLLECTOR_PARENT_DOMAIN


def check_senders(authenticated: str, accepts: tuple[str, ...], refuses: tuple[str, ...]) -> None:
    """Raises ValueError unless each accept sender can only pass through the
    domain rule: the account's own address passes even with no rule loaded."""
    for accept in accepts:
        if accept == authenticated:
            raise ValueError(f"accept sender {accept!r} is the authenticated address; it proves nothing")
        if not _in_accept_scope(accept.split("@", 1)[1]):
            raise ValueError(f"accept sender {accept!r} is outside the collector's sending scope")
    for refuse in refuses:
        if refuse.split("@", 1)[1] not in REFUSE_DOMAINS:
            raise ValueError(f"refuse sender {refuse!r} is not one of the out-of-scope names")


def _accept(smtp: smtplib.SMTP, sender: str, nonce: str) -> tuple[int, int, int]:
    mail_code, mail_text = smtp.mail(sender)
    print(f"ACCEPT  MAIL FROM:<{sender}> -> {_reply(mail_code, mail_text)}")
    rcpt_code = data_code = 0
    if mail_code == 250:
        rcpt_code, rcpt_text = smtp.rcpt(RECIPIENT)
        print(f"ACCEPT  RCPT TO:<{RECIPIENT}> -> {_reply(rcpt_code, rcpt_text)}")
        if rcpt_code == 250:
            try:
                data_code, data_text = smtp.data(_message(sender, nonce).as_bytes())
            except smtplib.SMTPDataError as exc:
                data_code, data_text = exc.smtp_code, exc.smtp_error
            print(f"ACCEPT  DATA -> {_reply(data_code, data_text)}")
    smtp.rset()
    return mail_code, rcpt_code, data_code


def _refuse(smtp: smtplib.SMTP, sender: str) -> int:
    code, text = smtp.mail(sender)
    print(f"REFUSE  MAIL FROM:<{sender}> -> {_reply(code, text)}")
    smtp.rset()
    return code


def run(secret: str) -> int:
    nonce = uuid.uuid4().hex[:12]
    address = collector.collector_address()
    check_senders(address, ACCEPT_SENDERS, REFUSE_SENDERS)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as smtp:
        smtp.ehlo()
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo()
        smtp.login(address, secret)
        accepts = [_accept(smtp, sender, nonce) for sender in ACCEPT_SENDERS]
        refuses = [_refuse(smtp, sender) for sender in REFUSE_SENDERS]

    passed, summary = verdict(accepts, refuses)
    print(f"{summary} (check id {nonce})")
    return 0 if passed else 1


def ehlo_only() -> int:
    """One connection, EHLO, QUIT: is submission accepting again? No login."""
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as smtp:
            code, _ = smtp.ehlo()
    except (smtplib.SMTPException, OSError) as exc:
        print(f"EHLO {SMTP_HOST}:{SMTP_PORT} -> no answer ({exc!r})")
        return 1
    print(f"EHLO {SMTP_HOST}:{SMTP_PORT} -> {code}")
    return 0 if code == 250 else 1


def main(argv: list[str] | None = None) -> int:
    if "--ehlo-only" in (sys.argv[1:] if argv is None else argv):
        return ehlo_only()
    secret = collector._load_recorded_secret()
    if secret is None:
        print(
            f"check_collector_sender_scope: nothing recorded under {collector.CREDENTIAL_LABEL!r} "
            f"in {collector.SERVICE_CREDENTIALS_PATH}; run the provisioning step first",
            file=sys.stderr,
        )
        return 1
    try:
        return run(secret)
    except ValueError as exc:
        print(f"check_collector_sender_scope: {exc}", file=sys.stderr)
        return 1
    except smtplib.SMTPAuthenticationError as exc:
        print(f"check_collector_sender_scope: authentication refused ({exc.smtp_code}); stop, do not retry", file=sys.stderr)
        return 1
    except (smtplib.SMTPException, OSError) as exc:
        print(f"check_collector_sender_scope: SMTP session failed: {exc!r}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
