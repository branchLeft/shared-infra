# Comment narrative for `test_nvmrc_node_exec.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Tests for scripts/nvmrc-node-exec.py, run against fakes in a temp directory.

The selector must run its command under the Node named by .nvmrc, not the
Node first on PATH. Fake `node` binaries stand in for the nvm install and
for whatever the shell would otherwise find, so the tests never depend on
the Node this machine happens to have.
```
