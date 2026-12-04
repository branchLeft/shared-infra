# Comment narrative for `read_sending_state.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-9)

```text
Reports the sending state on Stalwart. Read-only: sends only `/get` methods.

    python3 -I - < read_sending_state.py      (on mx1, as root; takes no arguments)

Prints sorted `domain`, `dkim`, `mailbox` lines, then the postmaster, abuse
and complaints role-address summaries. Never prints a credential, a private
key, a public key or any other field. See read_sending_state.md.
```
