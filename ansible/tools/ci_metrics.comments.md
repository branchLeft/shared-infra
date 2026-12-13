# ci_metrics.py: the narrative

`ci_metrics.py` computes the CI and delivery numbers for one repository from GitHub's run
records. A scheduled workflow runs it once a day, for one day, and keeps a small file per day.
The 7-day and 14-day figures are derived from those stored day files. A finished day is not
refetched; the runs that were still open when it was read are, cheaply (see "Late runs").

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
never counted in a window. A 403 or 429 is treated as a stop too, not retried.

The one retry: a server error (5xx) is retried once, and both requests are counted, so the count
is exact. Any other error is not retried. A run whose jobs still cannot be listed after that
retry is recorded as unreadable in the day file and the summary, and the day goes on.

The default budget is 600 calls, which fits within the built-in token's 1,000 an hour with room
to spare.

## Which runs are read

- The workflow list is read once, then the runs of each workflow for the day. Listing by
  workflow keeps it to a few calls.
- Jobs are read for the runs a number needs: pull request and scheduled runs of `ansible.yml`,
  push runs of `ansible-delivery.yml`, and push, scheduled and manual runs of `release.yml`. The
  old delivery file may be gone from the repository; then only `release.yml` runs are deliveries.
- The other completed runs of the day are sampled for the waited ratio. The sample takes every
  Nth run, in run id order, where N is the smallest whole number that fits the calls left. The
  day file states N, the runs sampled, how many other runs there were, and whether the sample
  was taken, cut short or skipped. A sampled run whose jobs cannot be listed is recorded as
  unreadable and does not spoil the day.
- GitHub answers at most 1,000 runs for one listing. If a workflow's listing for the day reaches
  that (GitHub's own count above 1,000, or a full thousand received), the day is marked partial
  with the workflow's name, no jobs are read for it, and the summary says so. A partial day is
  left out of every figure and is not read again, because reading it again would hit the same cap.

## Late runs

A day is read in the early morning after it ends. A needed run created late that day may still be
running, or waiting overnight for an approval, so it has no result yet. The day file records each
such run (id, workflow, event, created) in `open_runs`, and its numbers are not in the day yet.

On each later run, before the new day is read, the program re-reads the open runs of the days
from three days back up to the day being read (`REFRESH_DAYS`), oldest day first. For each run:

- one request for the run itself. If it is still open, nothing more is spent and it stays open;
- if it has finished, the jobs are listed (one request, or two when a server error is retried)
  and the run's numbers are added to its day: gate and release minutes, the waited-ratio
  minutes, and, for a scheduled run of `ansible.yml`, whether the night was red;
- a run GitHub no longer has is dropped.

The cost is capped: the whole re-read spends at most `REFRESH_CALLS` (60) of the budget, and
stops starting a run when fewer than `REFRESH_RUN_CALLS` (4) calls of the cap are left. One
finished run costs 2 calls, one still-open run costs 1. A day with no open runs costs nothing.
The rest of the budget goes to the new day, so the 600 calls still bound the whole run.

A day with open runs counts in the windows as it stands, and the summary says how many runs are
still open and being re-read. A run still open after the three days is given up: it stays in the
day file as open, and the summary counts it as left out for good. A day that is partial is not
re-read; it is read again whole.

A run re-run after its day was stored (a failed run run again the next day) is not seen: the day
holds the attempt that was latest when it was read.

## The definitions

Every label states what the number is counted over, and the summary shows n beside each number.

- **Ansible gate time to green.** Median, and p90 by nearest rank, over pull request runs of
  `ansible.yml` whose job `Lint and test the Ansible roles` succeeded: minutes from the run being
  created to that job finishing, from the job's latest attempt. A pull request whose gate failed
  or never finished is not in it. n is runs. The clock starts at run creation, not at the pull
  request's opening.
- **Delivery time to apply finished.** Over push runs of `ansible-delivery.yml` and runs of
  `release.yml` (push, schedule, manual), the apply jobs that succeeded: minutes from the run being
  created to the apply job finishing. The apply job is
  the one whose name, after the last `/`, starts with `apply`. n is apply jobs. This is not
  merge-to-host time: the clock starts when the run is created, after the merge, and stops when
  the apply job ends, not when a host last changed.
- **Delivery time to apply failed.** The same, for apply jobs that failed. Cancelled apply jobs
  are in neither number. No trend is kept for it.
- **Queue minutes per work minute.** Over the jobs that succeeded or failed, each job counted
  once from its latest attempt (a job carried over to a re-run is not counted twice), the queue
  minutes summed over the work minutes summed. Cancelled, skipped and unfinished jobs are not
  counted. The jobs come from every needed run in full plus the 1-in-N sample of the other runs,
  so the mix moves with N: read it as a trend, not as a measure of the whole pool. Dynamic runs
  are never listed. n is jobs.
- **Nights red.** Whether a scheduled run of `ansible.yml` existed that day, and whether it
  failed, counted over nights that had a scheduled run.
- **Last restore drill.** The latest successful run of a drill workflow file (`DRILL_WORKFLOWS`
  in the program: `return-drill.yml` and `restore-drill.yml`) in the stored days within 30 days.
  A run is a drill by its workflow file, not by the words in its name. Null means none is stored.

- **Releases by tag.** The number of runs of `release.yml` (push, schedule, manual) that had a
  successful apply job whose name, before the first `/`, is `deliver` or `deliver-held`. A run
  that reached two hosts is one release. Its apply jobs are in the delivery time figures; the run
  is also counted on its own (`releases_by_tag`). A run that failed is not counted. A day whose
  runs could not be read is reported as not computed, never as zero.
- **Changes that waited for the owner.** Not measured. A host held for the owner is in
  `deliver-held`; GitHub's run data does not say which commits a held host waited on, so no count
  or time is published and the summary says so.
- **Merged changes not yet on a host.** Read once a day from GitHub and from the checkout: the
  commits on `main` after the head commit of the newest delivery run (a push of
  `ansible-delivery.yml`, or a `release.yml` run) whose routine apply jobs succeeded (the run's
  `head_sha`), counted when `release_select.decide` says the commit's
  changed paths reach a host. It needs the full history of `main`, and it counts the commits of
  `origin/main` up to its tip, never the checked-out head, so a run on a branch does not count its
  own commits. A shallow checkout is reported as not computed, never as a number. The workflow
  checks out with `fetch-depth: 0` for this.
  A release run is no delivery by its colour, so `release.yml` is listed without a conclusion
  filter, 100 runs in one call. Its jobs are read newest first, and the read stops at the first
  run whose routine apply succeeded. Runs that delivered nothing are read and skipped. If the list
  or the call budget ends first, the figure says "not found within N runs" and gives no number.
- **Merged to running on the routine hosts.** From `ansible-delivery.yml` and `release.yml`. For
  each first-parent commit of `main` that reaches a routine host, the minutes from the commit's
  merge (its committer time) to the end of the first delivery job whose commit contains it. A
  delivery ends when its last routine host has finished, and only a delivery whose routine apply
  jobs all succeeded counts. A release by tag counts its `deliver` apply jobs only; `deliver-held`
  (hosts held for the owner) is not in it, and a release that delivered nothing to a routine host
  counts for none. Each commit is counted once, on the UTC
  day of that apply: the day's stored figure is the minutes for the commits that apply delivered.
  The 7-day and 14-day figures are the median, p90 and count over those stored values. A commit
  not yet applied is not in the median; "Merged changes not yet on a host" counts it. The applies
  are the newest ten applied deliveries among the listed release runs, so a day older than them is
  reported as not computed.
  This is the wait a change spends before a host runs it. It is not delivery time, which starts
  when the delivery run is created. The sampled queue figure leaves 20 calls unspent for this
  number, so the sample cannot use them all first.
- **Last return drill.** The latest entry in `ansible/tools/return_drills.json` (`host`, `date`,
  `run`). It reads "none yet" while the list is empty.

Workflows are matched by their file, from the workflow list. The run's display name is not used,
because it is free text.

## Not measured

- Apply seconds for each host. One apply job applies every host, and the job data (its steps and
  times) does not split it by host; the per-host verdicts are only in the job log. That is not
  read, so the number is not measured.

## Windows fill as days accrue

A 7-day figure uses the complete days of the last seven, and the same for 14. Until seven and
fourteen days are stored, the Markdown says how many days each figure has.

## Trend

A number is flagged when it moved the wrong way on each of the last three days. For each of
the last four days, the headline is recomputed from the stored days: the 7-day median for the
two timed numbers, the 7-day ratio for the waited number, and the 14-day count for the nights.
With fewer than four complete days among the last four, the trend column says `not enough days`
and never flags. If all four days are complete but one has nothing to measure, it says
`no value on a day`.

## Data quality

The summary has a section that says, for the last 14 days: how many days are stored and which
are partial and why; whether any day reached the 1,000-runs cap; how many runs could not be
read and on which days; how many runs were open when read, how many are still being re-read,
how many were given up and how many a re-read has added; the share of other runs sampled and
the 1-in-N used; the days whose sample was cut short or skipped for want of budget; and, for each
day, any per-day number (merged to running on the host) that could not be computed, with the
reason. Such a number never stops the others.
