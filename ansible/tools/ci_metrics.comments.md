# ci_metrics.py: the narrative

`ci_metrics.py` computes the CI and delivery numbers for one repository from GitHub's run
records and its release tags. A scheduled workflow runs it once a day, for one day, and keeps a
small file per day. The 7-day and 14-day figures are derived from those stored day files. A
finished day is not refetched; the runs that were still open when it was read are, cheaply (see
"Late runs").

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
  and the deliveries (see below).
- A delivery is a run on `main`: a push of `ansible-delivery.yml`, or a push, scheduled or
  hand-started run of `release.yml`, whose head branch is `main`. A run started on another branch
  is not a delivery, whatever its event, in the day figures or in a late re-read. A run whose
  answer names no branch is not a delivery either. Such a run is not read in full; it is sampled
  with the other runs, the same as any run that is not needed.
- The other completed runs of the day are sampled for the waited ratio. The sample takes every
  Nth run, in run id order, where N is the smallest whole number that fits the calls left. The
  day file states N, the runs sampled, how many other runs there were, and whether the sample
  was taken, cut short or skipped. A sampled run whose jobs cannot be listed is recorded as
  unreadable and does not spoil the day.
- GitHub answers at most 1,000 runs for one listing. If a workflow's listing for the day reaches
  that (GitHub's own count above 1,000, or a full thousand received), the day is marked partial
  with the workflow's name, no jobs are read for it, and the summary says so. A partial day is
  left out of every figure and is not read again, because reading it again would hit the same cap.

## Release tags

`release.yml` cuts one annotated tag `<host>/YYYY.MM.DD.N` for each host a release settled. The
tag's target is the commit that host runs, and its tagger date is the time it was cut. Its
message is `release of HOST at SHA (routine)` or `release of HOST at SHA (held)`: the word says
whether the apply went to a routine host or to a host the owner held and approved.

- One GraphQL query reads every delivered host's tags, one alias per host (`h0`, `h1`, ...),
  each `refs(refPrefix: "refs/tags/HOST/")` newest first by commit date, up to 100 a host. The
  prefix must end in a slash, and each name comes back relative to it (`YYYY.MM.DD.N`), so the
  host is the alias, never the name. Hosts are the ones `release_select` holds in its graph.
- A tag is read only if it is annotated, its message is one of the two forms above and names the
  same host and commit, its name is a release day, and it has a tagger date with its offset. A
  tag that fails any of these makes the whole read unread, with the reason. Nothing is dropped.
  The same goes for any GraphQL error, even beside data, and for a missing alias.
- A host with more than 100 tags reads as incomplete: the figures use the newest ones read.
- With no host tag at all, the merged figures are read from the applies of `ansible-delivery.yml`
  and the runs of `release.yml`, exactly as before the tags were read.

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
- **Delivery time to apply finished.** Over the delivery runs (push runs of `ansible-delivery.yml`,
  and push, scheduled or hand-started runs of `release.yml`, all on `main`), the routine apply
  jobs that succeeded: minutes from the run being created to the apply job finishing. A held apply job
  (`HELD_APPLY_JOB`, the owner-approved hosts) is left out: its wait is the owner's, and it is in
  the waited figure instead. A `release.yml` apply job is one of the two named in
  `RELEASE_APPLY_JOBS`, by its full name as GitHub lists it (caller job, then called job); a test
  reads `release.yml` and goes red when a name moves. n is routine apply jobs. This is not
  merge-to-host time: the clock starts when the run is created, after the merge, and stops when
  the apply job ends, not when a host last changed. No figure is left out for job names. A day
  with a host tag whose finished `release.yml` runs have no apply job under those names keeps
  its figures, and its note says that no apply job was seen.
- **Delivery time to apply failed.** The same, for routine apply jobs that failed. Cancelled apply
  jobs are in neither number. No trend is kept for it.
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
- **Releases by tag.** The distinct commits that a `release.yml` run tagged on the day, counted
  from the host tags (each tag's tagger date is its day). A commit tagged for two hosts is one
  release. Held and routine tags both count. Apply jobs are not counted here. Zero when the tags
  were read and none exist; no figure, with the reason, when the tags could not be read. A
  window's count is no figure when any day in it was unread.
- **Merged changes not yet on a host.** Read once a day, from the tags (or the applies) and the
  checkout: a first-parent commit of `origin/main` that reaches a host, whose newest delivery to
  that host does not contain it. A host's newest delivery is its newest tag or its newest
  successful apply of `ansible-delivery.yml`, whichever is later; a host with none counts as not
  on it. The hosts a change reaches come from `release_select.decide`, and only the hosts that a
  release delivers to count: the delivered hosts of `ansible/checks/delivered_hosts.json`, read
  through `release_cut.read_delivered`. Tags are asked for those hosts only. A commit that reaches
  only other hosts (for example one excluded by rule) is in no figure; the note says how many
  there were. It counts the commits of `origin/main` up to its tip, never the checked-out head,
  so a run on a branch does not count its own commits. It needs the full history of `main`: a
  shallow checkout is reported as not computed, never as a number. The workflow checks out with
  `fetch-depth: 0` for this. When a host has more tags than one page holds, and its oldest tag
  read is later than the start of the window a day needs (seven days before the day), that day
  has no merged figure and the note names the host.
- **Merged to running.** For each first-parent commit of `origin/main` that reaches a host, the
  minutes from the commit's merge (its committer time) to the moment the last of its hosts had
  it. A host's first delivery holding the commit is its first tag or apply that contains it, and
  the commit is live at the latest of those first deliveries. Each commit counts on the UTC day it
  went live, so a day's stored figure is the minutes of the commits that went live that day. The
  7-day and 14-day figures are the median, p90 and count over those stored values. A commit not
  yet on all its hosts is in neither this figure nor the waited one. It is the wait a change
  spends before it runs everywhere. It is not delivery time, which starts when the delivery run is
  created. The commits considered are those merged within seven days before the oldest delivery
  read. Each delivery holds a commit with one lookup on main's first-parent order; a commit off
  that line is checked with git.
- **Merged to running, changes that waited for the owner.** The same measure, for the commits
  whose first delivery to some reached host was a held tag. The owner approved those before they
  ran. It has its own median, p90 and n, and it is never in "Merged to running".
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
day, any per-day number (merged to running) that could not be computed, with the reason, and
whether the release tags were unread and why. Such a number never stops the others.
