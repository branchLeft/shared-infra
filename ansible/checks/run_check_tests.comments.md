# Comment narrative for `run_check_tests.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-22)

```text
Run the unit tests of ansible/checks in one of two parts, two worker processes at a time.

The tests of the checks took 7 to 12 minutes in one step, the longest leg of the full lint, and
they ran one after the other in one process, and a hosted runner has cores to spare. `main`
runs every test module except the ones named in SLOW_MODULES; `slow` runs only those, and the
`slow` leg also runs "Test the tools" in the workflow, so the two legs take about the same time
(before the move the `checks` leg took 9 to 12 minutes and `slow` 2.5 to 4.5 minutes). Both
parts together are every `test_*.py` in this directory, exactly once: a new module needs no
entry here and runs in `main`. The parts are chosen by file, and each file is loaded by its own
`discover` call, so a module that fails to import is reported as a failed test in the part it
belongs to, never dropped.

Within a part the tests are split into slices (at most SLICE_SIZE tests of one module each) and
the slices run side by side, two `python run_check_tests.py --worker` processes at a time.
A slice is run by unittest exactly as a serial run would run its tests. The run fails closed:
a slice whose process exits non-zero, writes no result, or ran a different number of tests than
it was given fails the run, and so does a total that differs from the number of tests collected.

Usage (from the repository root, with the tool environment's interpreter):

    python ansible/checks/run_check_tests.py main|slow [K[,K]/N]

A second argument runs only some shares of the part: `1,2/3` is the first two of three, `3/3`
the last. A test's share is a digest of its class's name, so every runner agrees on it.

    CHECK_TESTS_JOBS=1 python ansible/checks/run_check_tests.py main   # serial, in this process
```

## Block 2 (source lines 57-61)

```text
The workers started when the variable is not set. A hosted runner reports four cores, but the
tests start ansible-playbook and other heavy processes, and more than two workers slowed each
test by more than they gained. Measured on the runner, same tests, "Test the checks" and
"Test the slow checks" in seconds: 1 worker 381 and 169; 2 workers 223 and 97; 3 workers 199
and 166; 4 workers 265 and 174.
```
