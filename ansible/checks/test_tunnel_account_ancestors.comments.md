# Comment narrative for `test_tunnel_account_ancestors.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
tunnel_account_inputs_ancestors must be exactly the directories above the inputs directory.

The role refuses an inputs path whose parent is not a real, root-owned, not group- or
other-writable directory. That only protects the path if the list names every parent, root first;
a hand-kept list could drift from `tunnel_account_inputs_dir` unnoticed. This derives the list
from the directory and compares.
```
