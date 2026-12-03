# Comment narrative for `test_plan_output_size.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-22)

```text
The plan job of the gated apply reads one host's check-mode output and withholds all of it when it
is over 300,000 bytes (900,000 in all) or matches the secret scan. demo1's plan was once
1,029,385 bytes, far more than the files its roles ship, so two things are held here:

- a task of demo1's roles loops over nothing the host decides. A loop prints one line per item in
  every run, and a list made by a command on the host (the links under the scanned roots) has as
  many items as the host has links. A loop over a fixed list or a registered result of one is
  bounded by the role, and is not a finding. The one loop over a host list that remains is named in
  BOUNDED_HOST_LOOPS with the reason it is small.
- the refusal of the host scan (roles/demo1_build/tasks/_holder_scan.yml) names a bounded part of
  the unlisted paths. A host once held thousands, and a message naming every one was 486,151 bytes,
  printed twice, in front of the credential scan.
- the files the roles copy, with their diffs shown, add up to less than SHOWN_DIFF_BUDGET bytes in
  the worst single plan. Ansible skips the diff of a source over 104,448 bytes, and a task that sets
  `diff: false` shows none, so only the rest is counted, once per loop item. A copy that runs only
  on a host that already holds its files (PRESENCE_GUARDS) is skipped in the plan of a fresh host,
  so its bytes and a fresh host's other bytes never meet in one plan (see worst_plan_bytes).

See README.md, "test_plan_output_size.py".
```
