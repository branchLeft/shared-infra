# Comment narrative for `check_required_inputs.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-18)

```text
Every required input of a role a host applies must come from somewhere on that host.

A role's argument spec marks an input required, with no default. A pulled host passes no argument,
so the input must be supplied by one of these, all of them visible in the tree:

- the role's own defaults;
- the play's own vars;
- the role entry's own vars in the playbook;
- the host's row of the host_inputs loader, when the loader is applied earlier in the same play
  (the loader sets its facts only then, so a row after the role supplies nothing).

An input with none of these stops the host's run at the role's argument check, and that stop is
seen only by a plan on the host. This check finds it in the tree instead.

Usage (from the repository root, with the tool environment's interpreter):

    python ansible/checks/check_required_inputs.py
```
