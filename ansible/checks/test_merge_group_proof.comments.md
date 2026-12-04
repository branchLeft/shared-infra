# Comment narrative for `test_merge_group_proof.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-6)

```text
The fixtures are shaped like the live answer of the runs call of ``ansible.yml``. The one
green case is a completed, successful ``merge_group`` run on the exact commit, from the Ansible
workflow, on a queue branch; every other case drops exactly one of those clauses, so a check
that has gone blind to one clause fails its own test here and not in a review.
```
