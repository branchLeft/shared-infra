# Comment narrative for `advisory_passes.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-12)

```text
Count how many daily full runs in a row a container test has passed.

A pull request that puts a test on the blocking list, or takes one off, cites this count.
It reads the newest completed scheduled runs of the Ansible workflow on main, where every
shard is blocking for the run's own result, and counts the unbroken passes from the newest
run back. A run in which the shard did not pass, or in which no job of that name exists,
ends the streak. It only reads: the token in the environment needs no write scope.

    advisory_passes.py <shard id> [--n 5]

Prints ``PASS-STREAK=<k>`` and one line per run examined; exits 0 when k is at least n.
```
