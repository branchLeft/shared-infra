# Comment narrative for `test_runbook_scp_commands.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-8)

```text
The runbook describes provisioning mail/provision onto mx1, which may already
carry a copy from an earlier run. scp's semantics make the exact command shape
the whole difference between refreshing that copy in place and nesting a stale
one under it. A test process cannot exercise real scp/SFTP semantics without
a real sshd, so this asserts the command shape itself rather than the copy
behaviour.
```
