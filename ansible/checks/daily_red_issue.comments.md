# Comment narrative for `daily_red_issue.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-12)

```text
Say what failed when the daily full run of the container tests is red.

Mechanical on purpose: the run link and the failed shard ids, no mention, no assignee. It
starts, wakes or asks nobody. The workflow runs it with `--summary`, which prints the text
for the run's step summary and writes nothing to any repository, so the job holds read
permissions only. Without `--summary` it opens one plain issue (or comments on the open one)
with the workflow's own token; no workflow runs it that way now, and the issue code
(`report`, `LiveIssues`) is kept with its tests until it is removed on purpose.

    daily_red_issue.py --summary --run-id N
    daily_red_issue.py --run-id N
```

## Block 2 (source lines 95-99)

```text
        Send a JSON request to the repository and return the decoded answer.

        Raises:
            ApiError: The request failed.
```

## Block 3 (source lines 120-124)

```text
        Create the label; a label that already exists (HTTP 422) is the normal case.

        Raises:
            ApiError: The request failed for any reason but the label existing.
```
