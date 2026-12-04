# Comment narrative for `test_drift_caller.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-8)

```text
Structure tests for the nightly drift-check caller (.github/workflows/ansible-drift-check.yml).

The caller runs the check-only reusable workflow of branchLeft/github-workflows at an exact
tag, in the main-only ansible-plan environment, and passes it no secret. The committed caller must pass ``caller_findings``, and each weakening of it must be
named by it, so a check that has gone blind fails here and not in a review. The live proof
(a manual run, a scheduled run, a pinned-tag run and a drifted host) is the owner's and is
not a test here.
```
