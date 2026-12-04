# Comment narrative for `queue_proof.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-19)

```text
Decide whether the merge queue already ran one workflow on the commit a push is about to repeat.

A squash merge into main queues the pull request first. The queue runs every required check on a
`merge_group` event, and the push to main that follows runs the same workflow again on the same
commit, with no diff to test. Where a caller can prove the queue already passed, its push-time
run may be skipped. This script answers that proof.

It reads the answer of ``gh api repos/OWNER/REPO/actions/workflows/<file>/runs?head_sha=SHA`` and
prints ``tested=true`` or ``tested=false`` and a ``reason=`` line, ready to append to
``$GITHUB_OUTPUT``. It is true only when one run of that workflow has the event ``merge_group``,
the pushed commit as its head, a merge queue branch, and finished with the conclusion ``success``.
The event is judged here and is never narrowed by the API's own ``event`` filter, because a push
run of the same commit is green too. Anything unreadable, truncated or short of that is false, and
false means the caller runs its check in full.

The same clauses as ``ansible/checks/merge_group_proof.py``, generalised over the workflow path so
the docs-lint and standards callers can use them without a second copy of the rules.
```
