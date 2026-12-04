# Comment narrative for `test_patterns_typecheck.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-8)

```text
mypy reads its configuration from the directory it is started in, so the check names the
typed_module pattern's pyproject.toml with --config-file: that file holds the exclude for
the symbolic link in molecule/, which would otherwise register the same module twice. The
first test runs the check over the shipped tree and must pass. The second copies the tree,
seeds a second file with the module's name, and must fail with mypy's named error, so the
gate cannot pass in silence.
```
