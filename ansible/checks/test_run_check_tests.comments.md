# Comment narrative for `test_run_check_tests.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-5)

```text
Splitting the step "Test the checks" across two legs must not drop a check: a module left out of
both parts, run in both, or a leg that never runs its part would each pass in silence. Each
test's name states the rule it holds; the reasons are in run_check_tests.md.
```
