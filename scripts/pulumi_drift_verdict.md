# pulumi_drift_verdict.py

Run by `.github/workflows/pulumi-drift-check.yml`. Three commands. The script runs in jobs that
hold a plan environment's credentials, so it is the owner's file in CODEOWNERS, and CI type-checks
it with `mypy --strict`.

`guard` runs first, in a job with no credential and only `actions: read`. For each stack it reads
the Actions API (through `gh`, with the job's own token) for queued, waiting and in-progress runs
of the workflows that can apply or change that stack's state: `ci.yml` push runs for every stack,
and for tenants also `tenants-preview.yml` and the re-key job of `tenants-state-rewrap.yml`. It
writes, per stack, `<stack>=proceed|skipped|unreadable` and `<stack>_run=<workflow>:<run id>`.
The decision is the pure function `guard_decision`:

- `proceed`: no such run, or no such run has its apply job in progress. A run queued, or waiting
  for the apply's approval, has changed nothing yet and does not defer the stack.
- `skipped`: a run lists the stack's apply job as in progress. The overview names the run.
- `unreadable`: any read failed, or a page was not whole (fewer items than `total_count`), for a
  workflow the stack watches. A failed read is never `skipped`, even when another workflow shows a
  run. The guard's log line names the failed read's HTTP status and message (`reading ci.yml runs
failed: HTTP 403: ...`); the outputs carry only `unreadable`.

`check` judges one stack. It reads the `pulumi preview --refresh --json` output and four values from
the environment (never from arguments, so nothing the preview produced is parsed as a flag):
`PREVIEW_OUTCOME` (the preview step's outcome), `HAS_CHANGES` (the `plan-has-changes` verdict), and
`STATE_BEFORE` and `STATE_AFTER` (fingerprints of the stack's state, taken either side of the
previews). It writes a one-row table to the job summary and `verdict`, `counts` and `reason` to the
job output, and exits 1 unless the verdict is `CLEAN`.

- `CLEAN`: the preview succeeded and parsed, it reports no error diagnostic, the state's fingerprint
  is the same before and after, `plan-has-changes` says `false` on the preview without its refresh
  steps, and no step is an update, replace, create or delete. A preview of only `refresh`, `read`
  and `same` steps says so in its reason.
- `DRIFT`: the preview lists an update, replace, create or delete, or `plan-has-changes` finds a
  difference the steps do not show (a `same` step that differs, an output, the plan). Its reason
  says which.
- `UNREADABLE`: the preview failed or is not a preview, it reports an `error` diagnostic (the reason
  carries that diagnostic's first line, cleaned), a fingerprint is missing, the state changed while
  the check ran, the preview has refresh steps and its copy without them is missing or still has
  one, or `plan-has-changes` gave no verdict. Never read as clean.

Why a `refresh` step alone is not drift: `pulumi preview --refresh` reads each resource from the
provider into the state, and a refresh step lists the resource whether or not it differs. Its old
and new states are the same recorded state, so comparing them finds nothing. A live difference
shows as an update, replace, create or delete step, which `DRIFT` counts. So the check ignores
refresh steps and reads the rest.

Why `plan-has-changes` is given the copy without refresh steps: it returns at the first step that
is not `same` or a clean `read`, so one refresh step would stop it before its checks on the `same`
steps, the root outputs, `maybeCorrupt` and the plan. The copy is written by `filter`, and the
judge checks it is exactly the copy of the preview it was built from. Its `changeSummary` loses the
`refresh` count too.

`overview` reads each stack's guard answer and job result from the environment (`<STACK>_GUARD`,
`<STACK>_DEFERRED`, `<STACK>_VERDICT`, `<STACK>_COUNTS`, `<STACK>_RESULT`), prints one table, and
exits 1 unless every stack is `CLEAN` or `SKIPPED`. The guard is read first: `skipped` is `SKIPPED`
with a link to the run it deferred to, `unreadable` or no answer is `UNREADABLE`. For a stack that
proceeded, a job that was skipped, cancelled or failed before it gave a verdict is `UNREADABLE`.
The overview is the run's single red signal for a person or an agent reading the scheduled runs; it
files no issue.

What is printed: operation names as counts (a name that is not plain lowercase letters and dashes
is counted as `other`), fixed reason text, and the one cleaned first line of an error diagnostic
(printable ASCII only, anything that could break a table or a link replaced, cut at 120
characters). No resource name, type, address or property value, and every job output the overview
reads is matched against its fixed form first.

Tests: `test_pulumi_drift_verdict.py` (the three commands, the guard for found, none and API error)
and `test_pulumi_drift_check_workflow.py` (the workflow's shape).
