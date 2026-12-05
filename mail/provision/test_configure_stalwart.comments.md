# Comment narrative for `test_configure_stalwart.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 118-122)

```text
Every managed listener, checked individually for drift on each field
this script manages -- the exact gap the previous presence-only check
for "submission" left open (a listener could exist with the wrong
bind/protocol/useTls/tlsImplicit and never get fixed).
```

## Block 2 (source lines 843-848)

```text
_reconcile_security's literal JMAP method strings and call shape,
against a fake _jmap_call (unittest.mock, no live server) -- sabotage
proved these had zero coverage (renaming "x:Security/set" left the
whole suite green), and separately proved the empty-list guard
fires before any set call reaches the live server.
```

## Block 3 (source lines 1210-1214)

```text
main()'s final conditional restart is the one place this item
changes: once something changed and the restart runs, main() must not
report success until readiness is confirmed, and must not swallow a
readiness failure into a zero exit.
```

## Block 4 (source lines 1492-1498)

```text
run() turns a failed API call into one stderr line and exit status 1,
classified by what the failure says about the server: no answer (network),
an answer with an error status (HTTP), or a local problem such as a missing
file or binary. Each test fails inside the real _request/_jmap_call by
faking only urlopen, so the Authorization header is built before the
failure.
```
