# Comment narrative for `test_10_harden_updates_fail2ban.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-9, module docstring body)

```text
The script writes fixed /etc paths and has no environment seam for them, so
every system command is a logging stub on PATH, mktemp runs in a temp dir, and
each install payload is captured there. The config-file no-op branches are
reached only when a target already exists and matches byte for byte, which
these tests cannot arrange without touching /etc, so they are not covered.
HARDEN_SCRIPT_UNDER_TEST points the tests at a sabotaged copy of the script.
```
