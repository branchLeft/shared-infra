# pulumi_drift_verdict.py

Run by `.github/workflows/pulumi-drift-check.yml`. Three commands. The script runs in jobs that
hold a plan environment's credentials, so it is the owner's file in CODEOWNERS, and CI type-checks
it with `mypy --strict`.

`guard` runs first, in a job with no credential and only `actions: read`. For each stack it reads
the Actions API (through `gh`, with the job's own token) for queued, waiting and in-progress runs
of the workflows that can apply or change that stack's state: `ci.yml` push runs for every stack,
and for tenants also `tenants-preview.yml` and the re-key job of `tenants-state-rewrap.yml`. The
apply job each stack is watched by is named in `APPLY_JOB_NAMES` (for media,
`Apply (hetzner media, pulumi up)`, the job of `hetzner-media-apply` in `ci.yml`). It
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

The steps are the answer, not `plan-has-changes`. The engine lists what each resource would do, so:

- `CLEAN`: the preview succeeded and parsed, it reports no error diagnostic, the state's fingerprint
  is the same before and after, it lists the root stack once with its real operation, beside exactly
  one `refresh` of it (the real shape, below), `maybeCorrupt` is absent or
  `false`, every operation its `changeSummary` names is one this check knows, and no step creates,
  updates, replaces or deletes a resource. `plan-has-changes` is then a note, whatever it says: its
  reason is printed in the `Why` cell (`plan-has-changes: ...`). The one exception is a plan it could
  not read at all (its headline `Plan not understood, treated as changes`, for example an unknown
  goal key): its `true` then says nothing about what would change, so the stack is `UNREADABLE`. The preview does not say which
  output differs, because a new state holds no outputs; so an output difference is never read from
  the preview. It is seen only as `plan-has-changes` saying `true`.
- `DRIFT`: the preview lists an update, replace, create, delete or import (or `replace`'s
  `create-replacement` and `delete-replaced`, or `import-replacement`). An import brings a resource
  under management, so an apply changes the stack. The engine's step names are in
  pkg/resource/deploy/step.go at the Pulumi version CI pins, v3.278.0
  (https://github.com/pulumi/pulumi/blob/v3.278.0/pkg/resource/deploy/step.go). The `Why` cell names each one: its operation, its type and name, and the
  NAMES of the inputs that differ, for example `update ... (properties: rules)`. Never a value. A
  real replace is three steps and one count: it is named by its `replace` step.
  Also decided by output, for `network` and `estate`: a stack that other stacks read through a
  StackReference (`CONSUMED_OUTPUTS`, the union of `CONSUMED_HERE`, read by this repository's sources,
  and `CONSUMED_BY_GHOST_PLATFORM`, read by ghost-platform's infra stacks; the tests pin the first to
  the sources and every name to its stack's program) whose `plan-has-changes` says `true` with no changing step, so
  only its outputs would change. The saved plan (`--plan`) names the root's changed outputs, by
  key only, and the stack is DRIFT if one of them is an output a reader reads (the `Why` cell names
  it). Otherwise it is CLEAN, and the `Why` cell still lists the changed output names and says no
  other stack reads them. A plan that is missing or unreadable, has a shape this check does not
  know, or lists no changed output, is DRIFT: the reason says which.
  NOT SEEN BY ANY CHECK HERE: the readers in ghost-platform. This repository's CI cannot read
  ghost-platform's sources, so `CONSUMED_BY_GHOST_PLATFORM` is typed by hand from its main branch
  (read 23 Dec 2026: `infra/demo-host/index.ts` reads `edge1PublicIpv4`; `infra/hosts/index.ts` reads
  `estateLocation` from estate and `networkId` from network). A new reader there must be added to
  that set by hand, in the same change that adds the reader, or its output changes will not be drift.
- `UNREADABLE`: the preview failed or is not a preview, it reports an `error` diagnostic, a fingerprint
  is missing, the state changed while the check ran, the preview has refresh steps and its copy
  without them is missing or still has one, a step is of a kind this check does not know, the
  preview does not list exactly one root stack step that is not a refresh, or lists more than one
  `refresh` of the root (an empty preview has none), or lists no `refresh` of the root at all (a
  preview that did not look at the real resources cannot be CLEAN), `maybeCorrupt` is
  anything but absent or `false`, the `changeSummary` is missing, does not count the logical steps it
  lists (a bool is not a count), or counts an operation this check does not know, or `plan-has-changes`
  gave no verdict. A failed preview's `Why` cell carries its error diagnostic's first line. That line
  is not value-free: it is cleaned, and a URL, a host name, an IP address, a mail address as a whole, and a run of 20 or
  more secret-shaped characters (letters, digits, `/`, `+`, `=`, `_`, `-`) are replaced by `?`, but
  any other text of the error is printed as the provider wrote it. Never read as clean.

Names printed for a resource, a property are only the characters `A-Za-z0-9._:/-`; any other
character is `?`, and a run of 20 or more letters and digits with a digit in it is `?`.

`changeSummary` counts the logical steps only (`create`, `update`, `delete`, `replace`, `import`), as the
engine counts them: create and delete are not logical while they replace a resource. A `same` step
whose inputs differ from its state is not a change to a server; it is named nowhere.

Why a `refresh` step alone is not drift: `pulumi preview --refresh` reads each resource from the
provider into the state, and a refresh step lists the resource whether or not it differs. Its old
and new states are the same recorded state, so comparing them finds nothing. A live difference
shows as an update, replace, create or delete step, which `DRIFT` counts. So the check ignores
refresh steps and reads the rest.

The root stack's real shape. With `--refresh` the engine lists the root stack (`pulumi:pulumi:Stack`)
twice: once with op `refresh`, and once with its real op (`same` when nothing changed). The
recording job's previews (`pulumi_drift_fixtures/`) show this for every case. So the check takes exactly
one root step that is not a refresh, and exactly one `refresh` of the root beside it. Zero such steps,
two, two refreshes of the root, or no refresh of the root are UNREADABLE.

Why `plan-has-changes` is given the copy without refresh steps: it returns at the first step that
is not `same` or a clean `read`, so one refresh step would stop it before its checks on the `same`
steps, the root outputs, `maybeCorrupt` and the plan. The copy is written by `filter`, and the
judge checks it is exactly the copy of the preview it was built from. A recorded `changeSummary` has
no `refresh` count to lose: the engine counts logical steps only, so the copy keeps the summary as it is.

`overview` reads each stack's guard answer and job result from the environment (`<STACK>_GUARD`,
`<STACK>_DEFERRED`, `<STACK>_VERDICT`, `<STACK>_COUNTS`, `<STACK>_RESULT`), prints one table, and
exits 1 unless every stack is `CLEAN` or `SKIPPED`. The guard is read first: `skipped` is `SKIPPED`
with a link to the run it deferred to, `unreadable` or no answer is `UNREADABLE`. For a stack that
proceeded, a job that was skipped, cancelled or failed before it gave a verdict is `UNREADABLE`.
The overview is the run's single red signal for a person or an agent reading the scheduled runs; it
files no issue.

What is printed: operation names as counts, fixed reason text, the names of the resources a drift
lists (type and name), the names of the properties that differ, and the one cleaned first line of an
error diagnostic (printable ASCII only, anything that could break a table or a link replaced, cut at
120 characters, URLs, host names, addresses and secret-shaped runs replaced first). Never a property value,
and never an IP address, a mail address, a host name or a URL in an error line. A job output the overview reads is matched against its fixed form first; the reason and
the detail are passed through `table_text` again before the table.

The `check` step reads `PLAN_SUMMARY`, the path of plan-has-changes' summary file, for its note. It
is a file the action wrote on the same runner, and only its last line is read, cleaned.

Tests: `test_pulumi_drift_verdict.py` (the three commands, the guard for found, none and API error)
and `test_pulumi_drift_check_workflow.py` (the workflow's shape).
