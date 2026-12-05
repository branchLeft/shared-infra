# Comment narrative for `test_ci_login_pins.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-8)

```text
Pins on the ci_login role: its copies stay equal to their homes, and the missing source limit
stays visible.

The role carries its own copy of the key shapes (the sudoers_and_keys pattern is not called, so
the role imports no pattern) and of the trigger program's path (pull_trigger owns it). It has no
`from` option on purpose: the owner accepted keys that work from any address. Each pin is shown
red on a sabotaged copy of the files it reads, and green again once the file is put back.
```

## Block 2 (source lines 58-63)

```text
The sudoers task must show its content in the gated plan and must be checked by visudo.

A sudoers fragment holds command paths, not secrets, so `no_log` or `diff: false` on this
task would let the owner approve a replacement of it without seeing it. The tasks that
handle key material keep both; only this one is held to the opposite.
```
