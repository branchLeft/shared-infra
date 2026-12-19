# Comments moved from `test_host_look_pins.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Pins on the host_look role: the forced command and the read-only sudoers grant.

The role's constants are held equal to their home, `ansible/tools/host_look.py`, and each control is
shown to fail by sabotage: a judge reads the lines the role would write (the sudoers file and the
key line), and the same judge is run over a corpus of sabotaged lines, each of which must be refused
(red), then over the role's own lines, which must pass (green). The same judge is also run over a
copy of the role with one file changed, so a change to the role's files, not only to a string in the
test, goes red.

The forced command needs an SSH server, which the role's container test has not, so this test is the
control on the key line; the container test proves what sudo does for the account.
```

## Block 2 (above `findings: list[str] = []`)

```text
What is wrong with how a host applies host_look; empty when it is applied as on the others.

The role is on the host's list once, its playbook entry is exactly `role: ../roles/host_look`
(no parameter, tag or condition that could change the key or the grant), and the host's owner
file holds no `host_look_` value.
```
