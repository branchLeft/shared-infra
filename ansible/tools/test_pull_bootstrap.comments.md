# Comments moved from `test_pull_bootstrap.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Tests for the bootstrap record tool: what it writes, refuses, and how it matches Ansible.

Records are built from a temporary git repository of copies of this repository's files. A parity
test runs the role's own task with ansible-playbook and compares bytes.
```

## Block 2 (above `def __init__(self) -> None:`)

```text
A throwaway git repository holding copies of the files the tool reads.

Only commits on ``main`` are pushed to its bare ``origin``, which is what the tool must bind a
pin to.
```

## Block 3 (above `# A key of cloudInit.ts's PRODUCTION_LAYOUT, then the role file and v...`)

```text
The first boot's paths are the two roles' paths, not a second spelling that can drift.

A role moving its path would leave hosts enrolled by an older document naming a program the pull
no longer maintains; each path is held equal to the role variable that owns it.
```
