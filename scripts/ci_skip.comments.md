# Comment narrative for `ci_skip.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-15)

```text
Decide, from the changed paths, whether one ci.yml job's steps need to run.

Standard library only: the composite action `.github/actions/ci-skip` runs it
right after Checkout, before any job has set up a Python of its own. The
interface, the rules and why every error means "run" are written up in
ci_skip.md.

    EVENT_NAME=pull_request BASE_SHA=<sha> HEAD_SHA=<sha> PR_HEAD_SHA=<sha> \
        python3 scripts/ci_skip.py --unit monitoring-config-validate

prints two lines, `run=true|false` and `reason=<one line>`, ready to append to
$GITHUB_OUTPUT. This file is the one home of the path map: trace_reads.py and
the tests import it, none of them keep a copy.
```

## Block 2 (source lines 174-184)

```text
The base branch tip a pull request's test-merge commit was made on, or None.

On `pull_request` the checkout is the merge commit GitHub builds from the base branch
tip (first parent) and the pull request head (second parent). The event's own base sha
is where the branch stood when the pull request was opened or last pushed, so it goes
stale as the branch moves and a diff against it lists other pull requests' files. The
first parent is read from the commit object itself, so a depth-1 checkout is enough.
It is trusted only when `head` is a commit with exactly two parents whose second one
is the event's pull request head; anything else is None and the caller keeps the
event's base, which can only list more paths, never fewer.
```
