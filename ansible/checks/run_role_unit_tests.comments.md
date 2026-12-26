# Comment narrative for `run_role_unit_tests.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-19)

```text
Runs the unit tests of every Ansible role that ships a tests/unit directory.

Usage: run_role_unit_tests.py <ansible-dir>
  PYTHON  the interpreter that runs the tests (the pinned tool venv in CI).

Discovery is a directory listing, so a new role is picked up with no edit here. The run
fails when no role has a tests/unit directory, when a tests/unit is not a directory or holds
no test_*.py, when a suite runs zero tests or its unittest summary is missing or not the one
result line after the last Ran line, when any suite fails, and when a suite skips or
expected-fails a test: a role suite is a control, so a skipped test is a control that does
not run. Each suite runs from its role's directory with files/ and library/ on PYTHONPATH,
because the roles' tests import from both.

The lint job runs them in two legs, `light` and `heavy` (ROLE_UNIT_PART; see `HEAVY_ROLES`).
The roles run side by side, one worker each, so the step takes as long as its slowest role
rather than the sum of all of them. Each role writes its own log, and the logs are printed in
role order once every role has finished, so the output reads the same as a serial run. A role's
verdict is its own.
```
