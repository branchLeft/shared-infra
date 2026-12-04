# Comment narrative for `test_no_work_item_refs.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-6)

```text
A work item is named as the tracker's reference form, ``workspace#N``. Every text file under
``ansible/`` is read, so a reference cannot be shipped in a README, a test fixture or a role's
comments and slip past a check that only looks at one role. The pattern is written with an
escaped ``#`` so that this file does not contain the literal it forbids.
```
