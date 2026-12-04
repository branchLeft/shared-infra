# Comment narrative for `test_spool_paths_agree.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-11)

```text
The spool path roles agree with the roles on each side of them.

The collector dials an alias that `spool_paths` binds on `ops1`. The path logs in to an account
that `spool_path_account` makes on the far host and reaches the port the spool publishes. No role
may import another (ANS-12), so each shared value is copied into the role that needs it and this
test keeps the copies equal: the collector's shim port and descriptor directory, the far account's
name and loopback address, and the demo spool's drain port. It also holds the order the two roles
run in.

Each control a test names was run red on a sabotaged copy and green on the file as shipped.
```
