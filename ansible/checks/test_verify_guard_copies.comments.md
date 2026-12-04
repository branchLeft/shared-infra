# Comment narrative for `test_verify_guard_copies.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-19)

```text
Pins on the Molecule "scenario leaves verify out" guard, which every role copies.

A role that shares its Molecule steps between scenarios has an `assert_parts.yml` that refuses
a scenario whose `skip-steps.txt` leaves out `verify`. No role imports another (ANS-12), so each
role carries its own copy of the pattern, and this test is the one place that holds them equal.
It also holds the pattern to the harness's reading of the file (`read_skips` in
`ansible/harness/run_harness.py`): the harness splits the text with `str.splitlines()`, strips each
line, and drops blank lines and lines that start with `#`. A line is a verify line to the harness
exactly when it strips to `verify`, so the guard must see the same lines, including the ones
`splitlines()` breaks on besides LF: CR, VT, FF, FS, GS, RS, NEL, LS and PS.

The pattern is held in a single-quoted YAML scalar named `*verify_skip_pattern` in the task's
`vars`, and the task passes that variable to `regex_search`. A single-quoted scalar keeps every
backslash, so the regex sees the text the file holds, and the test runs that text.

Sabotage, the CI-runnable red and then green: put the narrow `(?m)^verify\\s*$` back in any copy,
or change one character of one copy, and `test_every_copy_is_the_one_guard` or the harness
comparison fails; restore the file and they pass.
```
