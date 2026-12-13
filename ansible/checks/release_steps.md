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

The push delivery is gone: `ansible-delivery.yml` is removed from the repository, so no push
delivers to a host, and the releases are the only route. `check_delivery.py caller` accepts the
file's absence. Once the switch is on, `decide` also reads `release-approval` and refuses unless it
exists with a reviewer (`approval_findings`, which the daily probe uses too).

### Day starts only, and a late start

`release.yml` starts twice a day, `30 8 * * *` and `30 13 * * *` UTC (`DAY_CRONS`), and has no
night schedule: GitHub starts scheduled runs hours late, and a night release has no automatic
return behind it yet, so a failure would page the owner at night. Two starts, so one late or lost
start does not cost the day. The window of a run is the clock's when it starts (`DAY_FROM_HOUR` to
`DAY_UNTIL_HOUR`, 08:00 to 20:00 UTC), scheduled or manual. A scheduled start that arrives outside
it is judged night by the gate and delivers nothing: `switch` is `off`, the run stays green, and
the summary says why. Only a manual run may release at night, and then only when the newest run of
the sweep (`ansible.yml`, by its schedule or by hand) on main at this same commit finished with
success; a sweep that is missing, queued, running, red, of another commit, or cannot be read means
no night release, said plainly. A day release does not wait for the sweep (a failure the sweep
would find is found by the next nightly sweep). Neither check reads anything while delivery is off.
Night returns when automatic return is live on the hosts.

### Two releases that overlap

Two overlapping releases can leave a wrong tag: W has planned a host but not applied it; X reverts
W, plans the host clean and tags X; then W applies. So, once delivery is on, `decide` reads the other
runs of `release.yml` on main (`overlap_problem`) and the jobs of each older one that has not
finished. While an older run has a `deliver`, `deliver-held`, `cut` or `cut-held` job not finished
(queued, running, or waiting for the apply's own approval), or is between jobs and not waiting for
the owner, this run delivers nothing: `switch` is `off`, the run is green, and the summary names
the older run and the job. The jobs are found by the names in `JOB_NAMES` (a call lists its inner
jobs as `<name> / <inner job>`), which `check_delivery.py release` holds equal to the `name:` of
each job of `release.yml`. A run that was started after this one, this run, and finished runs are
ignored. Anything that cannot be read (the run list, the jobs of an older run, this run's id) delivers
nothing. The run list is read page by page (`run_list`, 100 a page) until the total GitHub states
is reached, at most ten pages; a list not read whole delivers nothing.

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
- `deliver`, `deliver-held`, `cut` and `cut-held` never cancel a run that has begun, and the workflow
  holds no cancelling group. `check_delivery.py release` refuses each of these settings.

A waiting older run that has not yet got past `decide` is read by a later run as not waiting for the
owner: it blocks that later run until it finishes, which is the safe direction.

An older run that has held its blocking job for more than twelve hours (`STUCK_AFTER`, timed from
the job's start, or from the run's creation while it is queued) is not a quiet wait: this run ends
red and names it (`StuckRun`), and later releases do the same until that run is cancelled or fixed.

An older run that only waits at `approve` for the owner's click does not block. Its `recheck` reads
the newest tag of each held host from GitHub and refuses if one changed since `decide` recorded it,
so a held host that a newer release tagged is refused (`test_release_gate.py` has the case, and
`HeldHostTaggedByANewerReleaseTests` runs the gate's `recheck` on it). `recheck` also refuses when
a newer run of `release.yml` on main has a `deliver`, `deliver-held`, `cut` or `cut-held` job that
is not skipped (it got past `decide`), or when the runs cannot be read (`newer_problem`): the owner
is told to start a new release, so a held commit is never applied over a newer release's tag.

## What `decide` hands on

| output                    | meaning                                                                                            |
| ------------------------- | -------------------------------------------------------------------------------------------------- |
| `switch`                  | `on` or `off`                                                                                      |
| `window`                  | `day` or `night`: the clock's, UTC, read when the run starts (`DAY_FROM_HOUR` to `DAY_UNTIL_HOUR`) |
| `routine_only`            | the `only-hosts` value of `deliver`: routine hosts, spaces between, or `none`                      |
| `held_only`               | the `only-hosts` value of `deliver-held`: held hosts, or `none`                                    |
| `held_hosts`, `held_tags` | the gate's own values, handed back to `recheck` unchanged                                          |

No output is ever empty: an empty `only-hosts` means every host in the reusable workflow, so a list
with no host is the word `none`, which names no host and selects nothing. The gate's answer is read
whole before anything is handed on (`parse_split`): every key once, no key it was not asked for, a
reason for each host and for no other, no host in two lists, no `mx1` or `micros1`, no empty list.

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
host names and `mx1` and `micros1` are refused. A host whose newest tag already points at this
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
attempt, the sweep, the recheck and the two cuts (a real repository is read for the tag listing). `test_release_workflow.py` holds `release.yml` to `check_delivery.py release`.
