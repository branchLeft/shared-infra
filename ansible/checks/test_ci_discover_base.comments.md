# Comment narrative for `test_ci_discover_base.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-11)

```text
Tests for the commit a pull request is compared with in the Ansible discover job.

On a pull request the checkout is the test merge of the pull request into the base branch as
it stands now. The event's own base sha is where the branch stood earlier, so a diff against
it lists the files of every pull request merged since and ci_select.py then selects shards for
roles the pull request never touched. The first step of discover therefore diffs the merge
commit's first parent, but only when HEAD is a two-parent merge whose second parent is the
pull request's head; any other shape keeps the event's base, which lists more, never less.

These tests run that step's own shell text, taken from the workflow, in real git repositories.
```
