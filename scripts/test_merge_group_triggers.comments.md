# Comment narrative for `test_merge_group_triggers.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-9)

```text
Pin tests: every required check also runs on merge_group, and no deploy job can.

The merge queue tests a queued pull request on a gh-readonly-queue/main/... ref,
and only a `merge_group` run reports checks there. A required workflow without
that trigger leaves the queue waiting for a check that never arrives. The same
trigger must never reach a plan or apply job, which is why those carry an
explicit push-to-main condition.
```
