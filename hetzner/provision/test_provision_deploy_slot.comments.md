# Comment narrative for `test_provision_deploy_slot.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-12)

```text
Every line this script writes is a line sshd reads before deciding what a
credential may do, so its input validation is the whole of the boundary
between one tenant's deploy key and every other tenant's Compose slot. The
cases below are the ones that boundary exists for: a stack name that is not a
stack name, a key comment that tries to end the line it is on, a slot whose
name is a prefix of another's, a caller reaching for a stack it was not
granted, and one key installed against two slots -- which sshd resolves to
whichever entry it reaches first, silently.
```
