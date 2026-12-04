# Comment narrative for `test_no_new_hand_runbook_steps.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-6)

```text
A hand step is a fenced shell block in a ``RUNBOOK*.md`` file that reaches a host (``ssh``,
``scp`` or ``rsync``) and changes it (writes a file, installs a package, manages a unit, moves
files, changes a firewall). ``hand_runbook_steps.yml`` lists how many such blocks each runbook
holds. More blocks than listed fails, as does fewer, so the number only ever goes down.
```
