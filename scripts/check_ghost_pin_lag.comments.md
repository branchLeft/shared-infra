# Comment narrative for `check_ghost_pin_lag.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-18)

```text
Report every pinned ghost-platform consumer whose pinned files differ from ghost-platform main.

A host role here fetches programs from ghost-platform at one pinned commit and holds each to
a digest. That is exact, and it is also silent: a fix merged to ghost-platform reaches the
host only when someone bumps the pin, and nothing said when no one did. This check compares
each file a role pins at the pin with the same file at main. The rules, the registry and the
alert route are in check_ghost_pin_lag.md.

Usage:
    check_ghost_pin_lag.py [--summary FILE] [--main-ref REF]

Exit status:
    0  every pinned file is the same at main (EXIT_CURRENT)
    1  at least one pinned file differs from main, or is gone from it (EXIT_LAG)
    2  the check could not run: a pin or a source could not be read, or GitHub could not be
       reached (EXIT_ERROR). Kept apart from 1 so the log says which happened.
```
