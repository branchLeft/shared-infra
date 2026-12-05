# Comments moved from `test_carry_broker_release.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Tests for the tool that carries a verified broker release into the broker_deploy role.

Each bad release is refused with its own reason code and writes nothing. A good one is judged by
the role's own pin check, run with ansible-playbook, so tool and role cannot drift apart. A missing
ansible-playbook is a failure, not a skip.
```

## Block 2 (above `roles = self.root / "roles"`)

```text
Run the real pin check against the carried release with the written defaults.

It runs in a scratch role, since a play cannot end_role outside one and a role with no
release waits.
```
