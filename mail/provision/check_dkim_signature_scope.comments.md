# Comment narrative for `check_dkim_signature_scope.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Checks the DKIM-Signature headers of one sent message from a PublicPress
sender: exactly one signature, made with the sender's own domain
(d=publicpress.co.uk). Reads a raw message from a file (or stdin with -),
prints PASS or FAIL, exits 0 or 1. Makes no network connection and never
prints a signature value: only the d= tag, tag names and counts.
Why the signing domain is set where it is: RUNBOOK-mx1-provision.md, "DKIM records to publish".
```
