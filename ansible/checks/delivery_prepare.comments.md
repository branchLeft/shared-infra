# Comment narrative for `delivery_prepare.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-12)

```text
Prepare a delivery in one answer: did the merge queue test this commit, and which shards run.

The reusable workflow's discover job runs this program on a push to main (its ``prepare-command``
input), so the two things the delivery used to find out in jobs of their own cost no runner of
their own. It prints ``name=value`` lines in the form of ``$GITHUB_OUTPUT``: ``tested`` (the
proof of ``merge_group_proof.py``, read from the runs of ``ansible.yml`` for the pushed commit),
and ``shards`` and ``directories`` (the choice of ``delivery_select.py``).

Both halves fail toward testing: a proof that cannot be read is ``tested=false``, a selection that
cannot be made is every role and pattern. The program always exits 0, and the discover job
replaces an answer that lacks either line by ``shards=true`` and ``tested=false``.
```
