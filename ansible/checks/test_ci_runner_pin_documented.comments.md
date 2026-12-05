# Comment narrative for `test_ci_runner_pin_documented.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
The runner image pin has a written owner and exit: every pinned workflow points at it.

The Ansible workflows run on a fixed Ubuntu image, not `ubuntu-latest`, until the harness is
verified on the next image. A pin nobody wrote down drifts, so ansible/README.md carries a
section on it, and this test fails when a workflow takes the pin without a comment naming that
section or when the section is gone. The workflows are not listed in the README: the pointer is
in each workflow, so a new pinned workflow adds nothing to a shared page. The text is read as
text: the rule is one word on a line.
```
