# Comment narrative for `test_app_host_isolation.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-8, module docstring body)

```text
The script's destinations are absolute paths with no override, so these tests
cover what a clean host shows: the first-run branch, the order of the system
calls, and the failure exits. `install`, `systemctl` are logging stubs on PATH
and nothing is written. The no-op and rewrite branches need the real
destinations to exist, which only a host can show, so they are not tested here.
```
