# release_steps.py: the steps of the release workflow

`release.yml` runs the commands of this program and nothing else of its own. Each reads its values
from the environment (no expression is ever expanded inside a script) and fails closed: a value it
cannot read is a refusal, the step exits 1, and nothing after it runs.

- `release_steps.py switch` prints `switch=on` or `switch=off`.
- `release_steps.py decide` is the first job. It asks `release_gate.py split` (by its command line
  only) and hands the lists on as job outputs.
- `release_steps.py recheck` is the first step of `approve`, after the owner's wait. It refuses if
  a newer run of this workflow has got past `decide`, then asks `release_gate.py recheck`.
- `release_steps.py attempt` is the first step of both cut jobs, and `decide` makes the same
  check. Only the first attempt of a run may release: a re-run of failed jobs reuses the
  approval and the lists of the attempt before it, so a later attempt is refused with a message
  saying to start a new run of the Release workflow. The call jobs and `approve` are skipped on a
  later attempt, before the owner could be asked again.
- `release_steps.py check-key` is the next step of both cut jobs. It refuses in plain words, before a
  token is minted or a tag touched, when the key `RELEASE_APP_PRIVATE_KEY` of `release-cut` is not
  set (the workflow passes only whether it is set; an agent token cannot read that).
- `release_steps.py follow-on` is the `follow-on` and `follow-on-held` jobs: it starts the next
  release when main has moved on (see "Follow-on" below).
- `release_steps.py cut` is the `cut` job: the routine hosts a gated apply settled, never a held
  host. `release_steps.py cut-held` is the `cut-held` job: the held hosts, and only when `approve`
  passed in the same run. For each host: `release_cut.py next-tag` and `check`, and only then the
  tag is written.

## The switch

`DELIVERY_ENABLED` is `True`, and a day run of `release.yml` delivers. `decide` asks
`release_gate.py split` and prints the run summary (window, the three lists, a reason for every
host). `deliver` applies the routine hosts; `approve` waits for the owner when a held host would
change; `deliver-held` applies the held hosts the owner approved; `cut` and `cut-held` tag what the
calls settled. Every later job of `release.yml` has `needs.decide.outputs.switch == 'on'` in its
condition (`check_delivery.py release` requires that text). With the switch `False`, `decide` still
reads and prints, and no later job starts: no host is asked and no tag is cut.

The release starts on a push to `main` and by hand. A push to `main` is the only push that delivers:
`check_delivery.py release` holds `release.yml`'s own push trigger to `main` alone, and refuses any
other workflow that calls the gated apply while it has a push trigger and the switch is on. Once the
switch is on, `decide` also reads `release-approval` and refuses unless it exists with a reviewer
(`approval_findings`, which the daily probe uses too).

### Day window only, and the backstop

A push, a scheduled start or a manual run reads the clock when it starts: the day window is
`DAY_FROM_HOUR` to `DAY_UNTIL_HOUR` (08:00 to 20:00 UTC), and anything else is night.

`NIGHT_DELIVERY` (True in the committed tree, before go-live) makes a push, a scheduled start and a
follow-on deliver at night like a day one: `night_problem` returns None for them. With it False,
a push or a scheduled start at night is read, printed and green, and delivers nothing: `switch` is
`off` and the summary says why. A night merge is then carried by the next push, or by a scheduled
day start unless the hold described under the backstop applies, since a release delivers the commit its run
started on, and the follow-on starts the newer tip when main has moved on. A manual run by a person is unaffected by `NIGHT_DELIVERY`: it keeps the sweep rule below.

`NIGHT_DELIVERY` is `not GO_LIVE`, the one switch in `go_live.py`. Going live (owner only) makes it
False, and the gate holds every changed host for the owner's approval (`release_gate.md`).

The backstop is `on.schedule` with exactly the four crons `SCHEDULE_CRONS`, evenly spaced six hours
apart from 00:30 UTC (00:30, 06:30, 12:30 and 18:30). GitHub starts each scheduled run late, and each
start is late by its own amount, so no single delay stands for all of them. A scheduled start obeys
the same rules as a push: it delivers by day only, and is refused in words while another run is
busy. The backstop carries a merge that a refused run left behind. It is the only start that carries
a merge made at night, unless the newest run that delivered failed (next paragraph).

**A scheduled start after a failed delivery.** A scheduled start reads the other runs of this
workflow on main, newest first (`scheduled_hold`). The newest run that delivered decides: a run
whose `deliver` or `deliver-held` job ran and was not skipped. If one of that run's `deliver`,
`cut`, `deliver-held` or `cut-held` jobs ended `failure`, `timed_out`, `startup_failure` or
`action_required`, the scheduled start delivers nothing, and its summary names that run and says a
new merge or a manual start is needed. A host that run did not settle has no tag, so a schedule
would otherwise send it the same commits again by itself. A cancelled job is not read as a failure
here, so a cancelled delivery holds no schedule. Runs that delivered nothing do not hide a failure:
the newest run that delivered decides, so a later delivery that ended well releases the hold. A push and a manual start are not held by this. If the runs or their jobs cannot be read
whole, the scheduled start delivers nothing.

**Before go-live the failed-delivery hold only warns.** While `go_live.GO_LIVE` is False, the
scheduled start delivers after such a failure and prints a `::warning::` line naming what would
have blocked it. Runs or jobs that cannot be read whole still hold it. Once `GO_LIVE` is True the
hold above blocks.

**The backstop is a likely bound, not a promise.** A merge waits for the next start that lands in the
day window. `test_release_steps.py` (`BackstopTests`) holds that each start is read on its own, that
one worked case has a whole day with no delivering start, and that over 10,000 seeded random weeks,
with each start late by 8 to 19 hours, the longest wait stays within `BACKSTOP_LIKELY_WAIT_HOURS`
(36). Any later merge also carries what was left, so a merge that waits is delivered with the next
merge or the next start that lands by day, unless the failure described above holds the scheduled
starts. A release that fails is red: the failure stays on the run list until a later push or manual
start carries the merge.

How the count was chosen. A calculator (not shipped) drew each start's lateness on its own, in whole
minutes, over 10,000 random weeks, for 2, 4 and 8 evenly spaced starts a day from 00:30. The longest
wait for a delivering start, and the mean share of days with no start from 08:00 to 20:00 UTC, were:

| Lateness of each start | Starts a day | Longest wait | Share of days with no start 08-20 UTC |
| ---------------------- | ------------ | ------------ | ------------------------------------- |
| 8 to 19 hours          | 2            | 34.95 hours  | 0.000                                 |
| 8 to 19 hours          | 4            | 34.95 hours  | 0.000                                 |
| 8 to 19 hours          | 8            | 32.70 hours  | 0.000                                 |
| 0 to 19 hours          | 2            | 171.75 hours | 0.239                                 |
| 0 to 19 hours          | 4            | 120.33 hours | 0.056                                 |
| 0 to 19 hours          | 8            | 53.27 hours  | 0.003                                 |

No count brought the longest wait under 24 hours, in either band, so the count is 4, as the rule for
that case says. Four starts do not shorten the worst case below the two that were here before: with
8 to 19 hours of lateness it is still about 35 hours. With that lateness the 00:30 start always lands
in the day window (between 08:30 and 19:30), so the longest gap is a day plus the spread of the
lateness, about 11 hours. Lateness outside 8 to 19 hours is not covered by the bound: with 0 to 19
hours a day can have no delivering start at all.

A manual run by a person may release at night, and then only when the newest run of the sweep
(`ansible.yml`, by its schedule or by hand) on main at this same commit finished with success; a
sweep that is missing, queued, running, red, of another commit, or cannot be read means no night
release, said plainly. A day release does not wait for the sweep (a failure the sweep would find is
found by the next nightly sweep). Neither check reads anything while delivery is off. The go-live
switch sets `NIGHT_DELIVERY` to False, which restores the night rule for automatic starts.

Attended night expedite. A manual run not started by the bot's token, with an expedite reason, before
`NIGHT_EXPEDITE_UNTIL` (1 March 2027 00:00 UTC), passes `--expedite` to the gate at night: `ops1` and
`edge1` with a change are held, and `approve` runs for that run at night (`approvable` is `yes`)
only when one of them is held. The click covers only those held `ops1` and `edge1` hosts
(`held_only`); every other held host stays held for the day window. Unattended push and schedule
runs are not affected. The expedite is read as any actor other than the bot's token, so a dispatch
by the agent App is an expedite too; it still applies nothing without the click. The recheck refuses
an expedite decided before `NIGHT_EXPEDITE_UNTIL` once that instant has passed. A follow-on dispatch
is never attended. The gate places a night before 1 March 2027 as a day (release_gate.md,
`NIGHT_AS_DAY_UNTIL`), so until then the expedite holds no host and every change the day window
would apply is applied at night, unattended runs included.

A start that the bot's token made (`GITHUB_TRIGGERING_ACTOR` is `github-actions[bot]`) is a
follow-on. While `NIGHT_DELIVERY` is False it delivers by day only, and never takes the night path a
person's manual run has: at night it is refused in words, even with a green sweep of the commit.
While `NIGHT_DELIVERY` is True it delivers at night like a day one. The check reads the actor the
workflow passes in, not the event alone.

### Two releases that overlap

Two overlapping releases can leave a wrong tag: W has planned a host but not applied it; X reverts
W, plans the host clean and tags X; then W applies. So, once delivery is on, `decide` reads the other
runs of `release.yml` on main (`overlap_problem`) and the jobs of each older one that has not
finished. While an older run has a `deliver`, `deliver-held`, `cut` or `cut-held` job not finished
(queued, running, or waiting for the apply's own approval), this run delivers nothing: `switch` is
`off`, the run is green, and the summary names the older run and the job. The jobs are found by the
names in `JOB_NAMES` (a call lists its inner jobs as `<name> / <inner job>`), which
`check_delivery.py release` holds equal to the `name:` of each job of `release.yml`. A run that was
started after this one, this run, and finished runs are ignored. Anything that cannot be read (the
run list, the jobs of an older run, this run's id) is read again, three tries in all, ten seconds
apart (`READ_ATTEMPTS`, `READ_RETRY_SECONDS`). If the last try fails too, the job ends red and says
nothing was delivered by this run and that the next push carries the merge, and so does a scheduled
day start unless the newest run that delivered failed. A refusal because
an older run is busy stays green. The run list is read page by
page (`run_list`, 100 a page) until the total GitHub states is reached, at most ten pages; a list
not read whole delivers nothing.

An older run that holds none of those four jobs does not block: an older run whose only unfinished
jobs are `follow-on` or `follow-on-held`, or an approval waiting for the owner, changes no host, and
a merge it could not carry is carried by the follow-on of the release that is then started.

The removed push workflow (`ansible-delivery.yml`) is read first, and an unfinished run of it on
main is a refusal, not a wait: `decide` ends red and names each run by its id and status. Its owner
lets it finish, or rejects or cancels it (a waiting run awaits an approval: reject it, do not approve
it), and then starts a release. A waiting run approved later would put an older commit on the hosts,
so nothing here is treated as harmless. Until that is done, every release is refused in the same way.

An older run that may still deliver but has no job running yet (its decide is queued or running,
or it has no unfinished job at all) is a between-jobs wait, not a refusal: `overlap_problem` reads
the older runs again every `BETWEEN_JOBS_STEP_SECONDS` (10) for up to `BETWEEN_JOBS_SECONDS` (120),
and only then refuses. The clock and the sleep are passed in (`Pause`), so the tests run in no time.

### Follow-on: a merge that landed while a release was busy

A merge whose own run was refused for a busy older run must not wait for the next push. When a
run's deliveries have ended (`deliver` and `cut`, in any way), its `follow-on` job runs
`release_steps.py follow-on`: it reads main's tip from GitHub, and then:

- if the tip is the commit the run started on, it says "nothing has merged since" and stops;
- if this run's own `deliver`, `cut`, `deliver-held` or `cut-held` job ended `failure`, `cancelled`
  or `timed_out` (read from GitHub for this run), it says so and stops: a host that run did not
  settle has no tag, and a follow-on would apply the same commits to it again. This rule stops only
  the follow-on. A new push starts its own run and is not stopped by it. A scheduled start has its
  own hold (`scheduled_hold`, above). A job still running or waiting for the owner is not a
  failure here;
- if the clock is outside the day window, it says so and stops;
- otherwise it starts `release.yml` on `main` by `workflow_dispatch`, with `expedite` set to one line
  naming this run and the two commits. It does not look at other runs at that tip: a second run
  at the same tip is harmless, since it is refused while the first delivers, or finds every host
  at its target.

`follow-on-held` does the same after `approve`, `deliver-held` and `cut-held` have ended, when
`approve` was not skipped: a merge that landed while the held hosts waited. Both jobs hold
`contents: read` and `actions: write`, and no secret, no environment and no host. A commit that
A merge whose release failed is carried by a new push or a manual start. A scheduled start delivers
nothing while the newest run that delivered has failed, so until one of those runs, a failed merge
waits. A release whose plan GitHub's queue replaces with the drift check's plan ends red and waits
the same way, for the next merge or a manual start.

### Queueing: which runs wait, and which are cancelled

`decide` and `approve` are the two jobs where a newer run acts on an older one. The two cut jobs hold
their own groups, which never cancel; the two call jobs hold no group at all.

- `decide` (group `release-decide`, never cancels): one decide runs at a time. A newer run's decide
  waits, and GitHub drops an older one still waiting. A dropped run's decide is cancelled, so every
  later job of it is skipped (`cut` and `cut-held` need `decide` to have succeeded), nothing reaches a
  host, and `overlap_problem` and `past_decide` read it as finished and not delivered.
- `approve` (group `release-approve`, cancels): a newer release that gets to its own `approve`
  replaces an older run still waiting for the owner's click, so there is never more than one
  approval to give. A cancelled `approve` means `deliver-held` and `cut-held` do not run (each needs
  `approve` to have succeeded), while `cut` for the routine hosts of the same run is unaffected (it
  needs only `decide` and `deliver`). `approve` reaches no host, so cancelling it changes no host.
  An approval request can go stale. A newer run that has got past `decide` makes the older request
  refuse at `recheck`: safe, but red, and nothing is applied. A night run, or a run in which a host
  failed, asks nothing new. So approve only the newest run's request; if a newer run has delivered
  without asking, start a day run by hand.
- `deliver`, `deliver-held`, `cut` and `cut-held` never cancel a run that has begun, and the workflow
  holds no cancelling group. `check_delivery.py release` refuses each of these settings.

An older run whose `decide` is still queued is read by a later run as a between-jobs wait, not as
waiting for the owner: the later run reads again for two minutes, and then refuses if it still may
deliver, which is the safe direction.

An older run that has held its blocking job for more than twelve hours (`STUCK_AFTER`, timed from
the job's start, or from the run's creation while it is queued) is not a quiet wait: this run ends
red and names it (`StuckRun`), and later releases do the same until that run is cancelled or fixed.

An older run that only waits at `approve` for the owner's click does not block. Its `recheck` reads
the newest tag of each held host from GitHub and refuses if one changed since `decide` recorded it,
so a held host that a newer release tagged is refused (`test_release_gate.py` has the case, and
`HeldHostTaggedByANewerReleaseTests` runs the gate's `recheck` on it). `recheck` also refuses when
a newer run of `release.yml` on main has a `deliver`, `deliver-held`, `cut` or `cut-held` job that
is not skipped (it got past `decide`; a newer run whose decide is only queued does not count, and one whose decide is under way does), or when the runs cannot be read (`newer_problem`): the owner
is told to start a new release, so a held commit is never applied over a newer release's tag.

## What `decide` hands on

| output                    | meaning                                                                                            |
| ------------------------- | -------------------------------------------------------------------------------------------------- |
| `switch`                  | `on` or `off`                                                                                      |
| `changes`                 | `no` when every host is already at the target (nothing to read), otherwise `yes`                   |
| `window`                  | `day` or `night`: the clock's, UTC, read when the run starts (`DAY_FROM_HOUR` to `DAY_UNTIL_HOUR`) |
| `routine_only`            | the `only-hosts` value of `deliver`: routine hosts, spaces between, or `none`                      |
| `held_only`               | the `only-hosts` value of `deliver-held`: held hosts, or `none`                                    |
| `held_hosts`, `held_tags` | the gate's own values, handed back to `recheck` unchanged                                          |

No output is ever empty: an empty `only-hosts` means every host in the reusable workflow, so a list
with no host is the word `none`, which names no host and selects nothing. The gate's answer is read
whole before anything is handed on (`parse_split`): every key once, no key it was not asked for, a
reason for each host and for no other, no host in two lists, no `micros1`, no always-held `mx1` in
a routine or later list, no empty list.

`TARGET` is always `github.sha`, the commit the run started on, passed to `split` and `recheck` as
`--target`. The gate cannot tell whether its target is the commit the apply uses, so the workflow
never gives it a branch name or a fresh read of main (`check_delivery.py release` holds every
`TARGET` to `${{ github.sha }}`). The ref is always `refs/heads/main`.

A manual run needs `expedite`, one printable line of at most 300 characters. It is written to the
run summary with the actor and the account that started the run.

## `cut` and `cut-held`

The hosts are those the calls report as `settled_hosts` (a host's plan was clean, or it was applied
and the second run changed nothing). The plan covers every host, so a held host whose plan came
back clean is among the settled ones; a clean plan is not the owner's click, so `cut` takes the
settled routine hosts without the held ones (`HELD_HOSTS`), and `cut-held` takes the held hosts
that the second call (`deliver-held`) settled, in a job that runs only when `approve` succeeded in
this run. The second call's list alone: it plans every held host again, so a host that was clean in
the first call but whose apply then failed is not in it, and is not tagged. The names are read as
host names and `micros1` is refused. `cut` tags the settled hosts that are not held. A clean held
`mx1` is settled and held, so `cut` leaves it alone; the owner's approval tags it in `cut-held`,
and that runs only in a run where some held host would change (else `approve` does not run and
nobody is asked).
An always-held `mx1` that is settled but not in `HELD_HOSTS` means the gate was bypassed: `cut`
refuses the run before it reads anything. A host whose newest tag already points at this
commit (the first start of the day, when the second releases the same commit) is done: it is skipped with a
line in the summary and the run stays green, because `release_cut.py` refuses a second tag on one
commit. For each other host: `release_cut.py next-tag`, then `release_cut.py check`
(every rule of `release_cut.md`), then two writes with the token of the tag App
(`branchleft-host-tagger`, id `TAG_APP_ID`, a public constant; its key is the one secret of
`release-cut`), which is the only token in the program that writes: the tag object, then the tag. A host that
is refused or fails does not stop the others; the job ends red and the host heals on the next run.
Nothing here deletes or moves a tag.

## Not covered

- The wait the plan calls a settle wait before a tag is cut is not built: there is no verdict to
  wait for until the return route exists, and the gated apply's second run is the re-check.
- The tag message names the host and the commit only.
- A `release-cut` token is minted per run; the App's name, id and key are the owner's steps.

## Tests

`test_release_steps.py` runs every step against a fake runner: the switch, the environment read,
the target, the window, the justification, the lists (the gate's own rendering is read too), the
attempt, the sweep, the bot's day-only start, the recheck, the two cuts (a real repository is read
for the tag listing), the between-jobs wait and the follow-on. Its `World` is a fake GitHub with
main's tip, the runs and each job's state. `BurstTests` plays two merges during one delivery (three
did not finish in test time) and walks every order the steps can take: the read and the answer of
each decide, deliver and cut, the held jobs, the follow-ons, and the failures (an unreadable read,
a failed decide, a failed deliver, a follow-on that never runs). At two merges the walk visits
59924 distinct worlds and reaches 2308 distinct endings; each ending is checked for two deliveries
running at once, and a merge with no failure must be tagged. Each failure ending is then run
through the backstop, and its tip must be tagged by the end. `test_release_workflow.py`
holds `release.yml` to `check_delivery.py release`, including the follow-on jobs' permissions, the
secrets and environments they may not name, and the absence of a cancelling group.
