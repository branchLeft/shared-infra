# Comment narrative for `test_provision_mailboxes.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-7)

```text
Most of these cover the pure diff
functions (no network access, no live server needed); a smaller set uses
unittest.mock to exercise the credential resolve/persist ordering and
main()'s orchestration against a fake JMAP layer -- see the module-level
comment on ReconcileAccountsOrderingTests for why that split, not full
parity with the pure-function coverage, was judged sufficient here.
```

## Block 2 (source lines 261-275)

```text
_reconcile_accounts is the orchestration this round's review found a
real bug in (secret persisted after, not before, the network write that
uses it) -- these tests exercise it against a fake JMAP layer
(unittest.mock, no live call) to pin the fix: record-before-create, and
reuse-on-retry for a secret a previous partial run already recorded.

Deliberately not covered here or elsewhere: the raw HTTP/JMAP mechanics
in _request/_jmap_call/_upload_blob/_download_blob/_get_sieve_script.
That layer is a thin, mechanical wrapper around urllib (build a request,
add an auth header, parse JSON) with no branching logic of its own to
get wrong -- configure_stalwart.py's existing test suite draws the same
line (its _request/_jmap_call are equally untested), and this PR's own
live validation against mx1 already exercised every JMAP call this
script makes end to end. The risk this review surfaced was in the
orchestration logic around that layer, which is what these tests cover.
```

## Block 3 (source lines 479-487)

```text
Every wrapper's CREDENTIAL_LABEL must be distinct.

They share one flat `label:secret` file; `_load_recorded_secret` returns the
first line whose label matches and `_record_secret` appends unconditionally.
A duplicate label therefore mints a real app password, appends it, and from
then on returns *another service's* secret to both -- while every run
reports success and the new secret is unrecoverable. Copy-pasting a wrapper
is exactly how a new caller gets written, so this is checked rather than
left to review.
```
