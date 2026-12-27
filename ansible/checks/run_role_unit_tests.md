# run_role_unit_tests.py: the role unit suites

The lint job runs `run_role_unit_tests.py` once, and it runs the unit tests of every
`roles/*/tests/unit` directory found by glob, with no list to edit. A suite fails the step when it
fails, runs no test, or skips or expected-fails a test: a role suite is a control, and a skipped
test is a control that does not run, so `OK (skipped=N)` and `OK (expected failures=N)` both fail
the step and name the role.

## Two legs

The lint job runs the roles in two legs so the step takes about half as long. `ROLE_UNIT_PART`
names the leg: `light` runs every role not in `HEAVY_ROLES`, and `heavy` runs the roles in it
(the slowest in a run on main). Unset, every role runs. The script checks that the two parts are
every role exactly once (`split_problems`), and `test_run_role_unit_tests.py` holds that, with a
role left out of, or put in both parts, going red.
