# read_signing_rule.py

A read-only report of two rules on Stalwart on mx1: the rule that decides which
DKIM domain signs a message (`dkimSignDomain`), and the rule that decides who
may send (`isSenderAllowed`). It prints no mailbox, domain list, key or account.

## Running it

It takes no arguments and is piped to the host's Python in isolated mode:

    python3 -I - < read_signing_rule.py

It needs the admin credential at `/root/.stalwart-admin-credentials` and the
loopback API at `http://127.0.0.1:8080`. It must run as root on the mail host.
Nothing is installed.

## What it prints

Two rules, in this order. A rule that matches the shipped value prints one line:

    signing rule: shipped
    sender rule: shipped

The sender rule written for the collector's own account prints one line:

    sender rule: ours (trypublicpress.co.uk only)

Any other rule prints `not shipped`, then one line per branch in order, then the
else:

    signing rule: not shipped
    signing rule branch: if <expression> then <expression>
    signing rule else: <expression>

The same three forms apply to `sender rule`. A missing or null `match` means no
branches. A null value prints `(not set)` for the else. A property the server leaves
out of its answer is a failure, not a rule.

The rules are compared with the shipped value structurally, not as text. A
sender rule may be a plain string or the branch form.

## How expressions are shown

- An expression is printed only if it is printable ASCII and at most 500
  characters. Otherwise it prints as `(not printable)`.
- A string in the rule that is one plain address and nothing else is replaced before
  printing: `<our collector>` when it is exactly `collector@trypublicpress.co.uk`,
  otherwise `<an account>`.
- If an `@` is still in the text after that replacement, the whole expression
  prints as `(not printable)`. No part of a quoted or odd address is printed.
- Bare domain names are printed as they are.

## Failures

On any failure it prints one `read_signing_rule: <reason>` line to stderr and
exits 1. The reason is one of a fixed set of messages, which may hold a known JMAP
error name, an HTTP status or the Python exception class name. No traceback, no URL
and no response body is ever printed.

## What it never does

- It sends only two reads in one JMAP request:
  `x:SenderAuth/get` with `ids: ["singleton"]` and `properties: ["dkimSignDomain"]`,
  and `x:MtaStageMail/get` with `ids: ["singleton"]` and `properties: ["isSenderAllowed"]`.
  `assert_read_only` refuses any method not ending in `/get` before a byte is
  sent, and the unit tests check the request list.
- It prints no mailbox, domain, key or account name, except within a rule
  expression after the address replacement above.
- It never prints a credential. Every read names one property, so no other
  field of the singleton is read. If an answer holds the credential all the same,
  nothing is printed and it fails.
- It never sends the credential anywhere but the loopback API: `http_proxy` is
  ignored, and a redirect is a failure, not followed.
- It is self-contained: it imports nothing from the provisioning modules, so
  the single file can be piped over ssh. Two copies, the shipped sender rule and
  the collector's rule, are checked against the provisioning module by the tests.

## Tests

    cd mail/provision && python3 -B -m unittest test_read_signing_rule -v

The tests run against a fake JMAP reply. No host, no network. Each test run
fails if an `@` reaches stdout.
