# Comment narrative for `probe_checks.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-12)

```text
Bucket A is locked at creation (Governance, one day) and is the only bucket the
probe credential reaches. Bucket B has versioning and no lock. Bucket C is the
real configuration at probe size (Compliance, one day).

Two rules protect the account and are pinned by the tests:

- nothing is ever written to bucket C, because an object under Compliance
  retention cannot be deleted by anyone, nor can the bucket that holds it;
- a refusal only counts as one when the server answered with an error. A
  connection fault is an ERROR row, never a pass.
```
