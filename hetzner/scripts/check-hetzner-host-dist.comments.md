# Comment narrative for `check-hetzner-host-dist.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-13)

```text
Refuses a hand preview or apply against a stale compiled @branchleft/hetzner-host.

The stacks link the package with `link:../hetzner-host`, and its entry point is
the compiled dist/index.js. A `git pull` rewrites the .ts sources and leaves
dist/ as it was built, so a stack would plan against a program nobody reads.

    check-hetzner-host-dist.py [--package DIR]

Exits 0 when every non-test source has a compiled output at least as new as the
source, and 1 otherwise, naming each stale pair and the rebuild command. Reads
files only; contacts nothing.
```
