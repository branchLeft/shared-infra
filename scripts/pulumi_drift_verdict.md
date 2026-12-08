# pulumi_drift_verdict.py

Run by `.github/workflows/pulumi-drift-check.yml`. Two commands.

`check` judges one stack. It reads the `pulumi preview --refresh --json` output
and four values from the environment (never from arguments, so nothing the
preview produced is parsed as a flag): `PREVIEW_OUTCOME` (the preview step's
outcome), `HAS_CHANGES` (the `plan-has-changes` verdict), and `STATE_BEFORE`
and `STATE_AFTER` (fingerprints of the stack's state, taken either side of the
previews). It writes a one-row table to the job summary and `verdict`, `counts`
and `reason` to the job output, and exits 1 unless the verdict is `CLEAN`.

- `CLEAN`: the preview succeeded and parsed, the state's fingerprint is the
  same before and after, `plan-has-changes` says `false`, and no step is a
  change.
- `DRIFT`: the preview lists a change, or `plan-has-changes` says there is one
  (an output-only difference or a plan shape it does not understand counts, and
  its reason line in the job summary says which).
- `UNREADABLE`: the preview failed or is not a preview, a fingerprint is
  missing, the state changed while the check ran, or `plan-has-changes` gave no
  verdict. Never read as clean.

The reason is fixed text. Only operation names (`create`, `update`, `replace`,
`delete` and the rest, as counts) leave the preview; a name that is not plain
lowercase letters and dashes is counted as `other`. No resource name, type,
address or property value is printed.

`overview` reads each stack job's `verdict`, `counts` and result from the
environment (`<STACK>_VERDICT`, `<STACK>_COUNTS`, `<STACK>_RESULT`), prints one
table, and exits 1 unless every stack is `CLEAN`. A stack whose job was
skipped, cancelled or failed before it gave a verdict is `UNREADABLE`. The
overview is the run's single red signal for a person or an agent reading the
scheduled runs; it files no issue.

Tests: `test_pulumi_drift_verdict.py`.
