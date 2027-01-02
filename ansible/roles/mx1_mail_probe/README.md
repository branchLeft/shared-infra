# mx1_mail_probe

Sends one test message through mx1 every ten minutes, looks for the earlier ones in a mailbox we hold
outside mx1, and writes when the last one arrived. The owner's alert (`Mx1MailProbeNotArrived`, in
`hetzner/monitoring/render.ts`) pages when no probe has arrived for 30 minutes.

## What it places (only while `mx1_mail_probe_enabled` is true)

- `/usr/local/sbin/branchleft-mx1-mail-probe`: a typed program (`files/branchleft_mx1_mail_probe.py`).
  Each run first searches the outside mailbox (IMAP over TLS, read only) for each pending probe by its
  Subject, then submits one new probe through mx1 (SMTP submission with STARTTLS).
- A service and a ten-minute timer (`branchleft-mx1-mail-probe.{service,timer}`).
- `branchleft_mx1_mail_probe_switch.prom` in the node_exporter textfile directory: a gauge of 1. The alert
  holds only while it is 1, so with the switch off the alert cannot fire.
- The program writes `branchleft_mx1_mail_probe.prom`: the last arrival time (absent until one arrives), the
  last submission time, and the count pending.

## What the owner seals (never this role)

- `/etc/branchleft/mx1-mail-probe/config.json`: the submit host and port, the submit user, the from and to
  addresses, the IMAP host, port, user and mailbox, and two paths to password files. Keys are listed in
  `parse_config`. Addresses live here, never in source.
- The two password files the config names. Root-only, sealed by the repository's existing sealed route.

## Defaults

Off. No default names a paid service, a US hyperscaler, or a real mailbox. Example values in tests use
`example.test`.

## Failure behaviour

A failed run (config or password missing, the mailbox search or the submission failing, a damaged state
file) exits 1, writes nothing, and never records a zero. The last-arrival gauge then ages until the alert fires.

## Tests

- `tests/unit/test_mx1_mail_probe.py`: fake SMTP and IMAP. Refusals change nothing, arrivals are recorded,
  no secret or address is in any reason.
