# ci_metrics.py: the narrative

`ci_metrics.py` computes the CI and delivery numbers for one repository from GitHub's run
records. A scheduled workflow runs it once a day, for one day, and keeps a small file per day.
The 7-day and 14-day figures are derived from those stored day files. Nothing is refetched.

## Usage

    GH_TOKEN=... ansible/tools/ci_metrics.py branchLeft/shared-infra --out-dir DIR \
        [--history-dir DIR ...] [--day 2026-12-07] [--backfill-days N] \
        [--budget 600] [--rate-floor 50]

- `--day` is the day read. The default is yesterday, UTC.
- `--history-dir` holds the day files of earlier runs. The workflow restores them from an
  earlier run's artifact. Every day file read is copied into `--out-dir`, so the artifact of
  this run carries the whole history forward.
- `--backfill-days N` reads up to N days, newest first, and skips days already stored complete.
  It obeys the same budget, so a backfill stops when the budget is used up.

It writes `ci-metrics-day-<date>.json` for each day read, and `ci-metrics-<date>.json` and
`.md` for the summary. The Markdown is appended to `GITHUB_STEP_SUMMARY` when that is set.

## The call budget

Every request goes through one counter. The counter refuses a request once the budget is used
up, and it refuses one when GitHub's `X-RateLimit-Remaining` header is below the floor. The
program then writes the partial day, names the reason, and exits with status 3. A partial day is
never counted in a window. A 403 or 429 is treated as a stop too, not retried. There are no
retries anywhere, so the count is exact.

The default budget is 600 calls, which fits within the built-in token's 1,000 an hour with room
to spare.

## Which runs are read

- The workflow list is read once, then the runs of each workflow for the day. Listing by
  workflow keeps it to a few calls.
- Jobs are read for the runs a number needs: pull request and scheduled runs of `ansible.yml`,
  and push runs of `ansible-delivery.yml`.
- The other completed runs of the day are sampled for the waited ratio. The sample takes every
  Nth run, in run id order, where N is the smallest whole number that fits the calls left. The
  day file states N, the runs sampled, and whether the sample was taken, cut short or skipped.

## The definitions

These are the definitions the 8 December measurement used, so the numbers stay comparable.

- **Pull request checks green.** Minutes from a `pull_request` run of `ansible.yml` being
  created to its job `Lint and test the Ansible roles` succeeding. The latest attempt counts.
  The clock starts at run creation, not at the pull request's opening.
- **Release, start to apply finished.** Minutes from a run of `ansible-delivery.yml` being
  created to its apply job succeeding. The apply job is the one whose name, after the last
  `/`, starts with `apply`.
- **Minutes waited per minute of work.** Over the jobs read that succeeded or failed, the
  queue minutes summed, over the work minutes summed. Dynamic runs are never listed.
- **Nights red.** Whether a scheduled run of `ansible.yml` existed that day, and whether it
  failed.
- **Last restore drill.** The latest successful run named or filed as a drill, in the stored
  days within 30 days. Null means none is stored.

Workflows are matched by their file, from the workflow list. The run's display name is not used,
because it is free text.

## Windows fill as days accrue

A 7-day figure uses the complete days of the last seven, and the same for 14. Until seven and
fourteen days are stored, the Markdown says how many days each figure has.

## Trend

A number is flagged when it moved the wrong way on each of the last three days. For each of
the last four days, the headline is recomputed from the stored days: the 7-day median for the
two timed numbers, the 7-day ratio for the waited number, and the 14-day count for the nights.
A missing day is never flagged.

## Not computed

Merged changes not yet on a host need the workspace's `state.py`, which lives in another
repository. That number is null, with a note.
