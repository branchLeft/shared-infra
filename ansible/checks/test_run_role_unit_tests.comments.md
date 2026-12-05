# Comment narrative for `test_run_role_unit_tests.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-6)

```text
Each case builds a scratch ansible/ tree in a temporary directory and runs the script over
it with the interpreter that runs this suite. The workflow tests pin that the lint job calls
the script once, and that no second copy of the unittest command for tests/unit is left in
the workflow.
```
