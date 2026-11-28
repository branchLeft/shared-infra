# Comment narrative for `test_suite_size.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-17)

```text
See test_suite_size.md.

The expected number lives in test_counts/<module>.txt, one small file per test
module, rather than as one constant for the whole directory. A single number is a
line every pull request that adds a test must edit, so two unrelated pull requests
adding tests to different modules collided on it. With one file per module they
touch different files and merge cleanly; only two pull requests changing the same
module's test count still meet, and they should.

The control is the same, and finer: a module that failed to
import or was deleted still turns the run red, and so does a test module with no
count file, a count file with no module, or a module whose count differs. The
directory test_counts/ is owned by the same CODEOWNERS owner as this file.
```
