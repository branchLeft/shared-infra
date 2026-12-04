# Comment narrative for `test_nat_gateway.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-9)

```text
The script's destinations are absolute paths with no override, so these tests
cover what a clean host shows: the first-run branch, the order of the system
calls, and the failure exits. `install` and `systemctl` are logging stubs on
PATH and nothing is written. The no-op and rewrite branches need the real
destinations to exist, which only a host can show, so they are not tested here.
```
