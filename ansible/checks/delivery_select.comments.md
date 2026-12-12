# Comment narrative for `delivery_select.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-23)

```text
Choose the Molecule shards a delivery run executes, from the commits it delivers.

The delivery used to run every shard on every push to main. This program reads the files
changed since the last commit whose delivery checks passed, hands them to ``ci_select.py`` (the
rules the pull request gate uses), and prints the two job outputs as ``name=value`` lines:
``shards`` (``true`` when any shard must run) and ``directories`` (the role directories to
test, one per line, relative to ``ansible/``, in the form the reusable workflow's
``role-directories`` input takes).

Two rules keep a narrow run honest, and both err towards running more.

The base is not simply the commit before the push. A delivery run is cancelled when the next
push arrives, so the commit before may never have had its shards run: its changes would then
reach the host untested by the push that follows. The base is the nearest first-parent ancestor
of the previous tip whose delivery run finished its lint and every shard green (``tested_base``),
or, with the lint and shards skipped, whose discover job's merge-queue confirm step succeeded.

Any failure of any step prints the full selection: every role and pattern. The step of the
reusable workflow that runs ``delivery_prepare.py`` (which calls this program) does the same when
the program itself cannot run. Nothing here may print an
empty selection except for a diff that names no file a shard reads. The rules are in
ansible/checks/delivery_select.md.
```

## Block 2 (source lines 152-156)

```text
    Return whether the job lists its merge-queue confirm step exactly once, and it succeeded.

    A job with no step list, a step that is not a mapping, a missing step or a repeated one is
    not a proof: the answer is False, never a guess.
```

## Block 3 (source lines 171-180)

```text
    Return whether the jobs of one delivery run show its lint and shards finished green.

    The discover job must have succeeded. The lint job must have succeeded, and then at least
    one shard must exist and every shard must have succeeded; or the lint job was skipped, which
    is how a run that the merge queue vouched for shows. Then no shard may be anything but
    skipped or succeeded, and the discover job's confirm step must have concluded success: that
    step is the only proof the queue passed the commit, and it is skipped on a run that tested
    its own tree. A job that is cancelled, failed, still running or missing is not a pass, so a
    run that the next push cancelled is never taken as the base.
```

## Block 4 (source lines 208-212)

```text
    Return every job of the latest attempt of a run, across pages.

    Raises:
        SelectionError: the answer is not the list of jobs GitHub documents, or is too long to read.
```

## Block 5 (source lines 236-240)

```text
    Return whether a delivery run of ``sha`` finished its lint and shards green.

    Raises:
        SelectionError: a run list or a job list cannot be read.
```

## Block 6 (source lines 263-271)

```text
    Return the first commit of ``history`` whose delivery checks passed, else None.

    ``history`` is the previous tip and its first-parent ancestors, newest first. The first
    one that passes is the base: everything after it has had no delivery shard run. A commit
    that is not a commit id is skipped, never taken as a base.

    Raises:
        SelectionError: a run list or a job list cannot be read.
```

## Block 7 (source lines 279-283)

```text
    Return the standard output of one git command in ``root``.

    Raises:
        SelectionError: git exits with an error.
```

## Block 8 (source lines 324-328)

```text
    Return ``before`` and its first-parent ancestors, newest first, up to the walk limit.

    Raises:
        SelectionError: ``before`` is not a commit this checkout holds.
```

## Block 9 (source lines 337-341)

```text
    Return the files that differ between two commits, renames shown as a delete and an add.

    Raises:
        SelectionError: git cannot diff the two commits.
```

## Block 10 (source lines 347-351)

```text
    Return the shards of the tree, listed by the program the workflows run.

    Raises:
        SelectionError: the list is empty or malformed.
```

## Block 11 (above `kept: list[str] = []`)

```text
Return the lines of a YAML settings file that are not blank and not full-line comments.

None when the text cannot be shown to hold only plain settings: a block scalar, a line with
an odd number of quote marks or a backslash in a double-quoted string, and a plain scalar's
continuation after a blank or comment line may carry a ``#`` line or a blank line as content,
so the comparison is refused.
```

## Block 12 (above `PROOF_WORKFLOWS`)

```text
The workflows whose finished run on main vouches for a commit's checks, with the events that
count. The push delivery counts on a push. The release counts on a schedule or a manual run, and
only when the run is of main: a manual run of another branch or of a tag has that name as its
head branch and is no evidence. A commit that no delivery tested but a release did is a base all
the same, since both run the one reusable workflow's lint and shards.

The release's run list is read second, and an error reading it (the workflow may not exist yet,
which GitHub answers with a 404) is no evidence, never a failure. Less evidence can only give an
older base and so a larger diff, so more shards. An error reading the delivery's own list still
raises, as before.
```
