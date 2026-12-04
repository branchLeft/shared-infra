# Comment narrative for `test_deploy_tooling_sudoers_seam.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-9)

```text
Check that the sudoers grant the role expects is the one the host's first boot writes.

The role never writes the CI deploy account's sudoers drop-in: cloud-init does, from the
constant `DEPLOY_SUDOERS` in `hetzner-host/cloudInit.ts`. The role reads the drop-in and
refuses anything but its own expected line, built in `vars/main.yml` from the wrapper path.
The two live in different languages and repositories' directories, so this test compares the
whole line, not only the path: a change to a runas, a tag such as `SETENV:`, or the path in
either one alone fails here.
```
