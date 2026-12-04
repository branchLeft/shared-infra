# Comment narrative for `test_rotate_admin_credential.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Unit tests for rotate_admin_credential.py. main()'s orchestration is
exercised against a fake JMAP layer (FakeStalwart, standing in for
_can_authenticate/_jmap_call) so no network call or live server is needed.
Deliberately not covered: the raw HTTP mechanics in _request itself -- a
thin, non-branching wrapper around urllib -- same line
test_provision_mailboxes.py's ReconcileAccountsOrderingTests draws for the
identical wrapper shape.
```
