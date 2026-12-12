# release_steps.py: the steps of the release workflow

`release.yml` runs four commands of this program and nothing else of its own. Each reads its values
from the environment (no expression is ever expanded inside a script) and fails closed: a value it
cannot read is a refusal, the step exits 1, and nothing after it runs.

- `release_steps.py switch` prints `switch=on` or `switch=off`.
- `release_steps.py decide` is the first job. It asks `release_gate.py split` (by its command line
  only) and hands the lists on as job outputs.
- `release_steps.py recheck` is the first step of `approve`, after the owner's wait. It asks
  `release_gate.py recheck`.
- `release_steps.py check-key` is the first step of `cut`. It refuses in plain words, before a
  token is minted or a tag touched, when the key `RELEASE_APP_PRIVATE_KEY` of `release-cut` is not
  set (the workflow passes only whether it is set; an agent token cannot read that).
- `release_steps.py cut` is the `cut` job. For each host a gated apply settled it asks
  `release_cut.py next-tag` and `check`, and only then writes the tag.

## The switch

`DELIVERY_ENABLED` is `False`. While it is, `decide` runs, asks the gate, prints in the run summary
what the run would do (window, the three lists, a reason for every host) and says
`Delivery is switched off`. Its output `switch` is `off`, and every later job of `release.yml` has
`needs.decide.outputs.switch == 'on'` in its condition (`check_delivery.py release` requires that
text), so none starts: no host is asked and no tag is cut. `test_release_steps.py` pins the
constant off, and a sabotage test shows it going red when it is on.

Turning delivery on is one change: `DELIVERY_ENABLED = True`, with the matching line of the pin in
`test_release_steps.py`, in a pull request the owner merges (the whole of `ansible/checks/` is
owned). The owner's steps come first; see the pull request that added this file. Once on, `decide`
also reads `release-approval` and refuses unless it exists with a reviewer (`approval_findings`,
which the daily probe uses too).

## What `decide` hands on

| output                    | meaning                                                                                                                                        |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `switch`                  | `on` or `off`                                                                                                                                  |
| `window`                  | `day` or `night`: a schedule's window is its cron's; a manual run's is the clock's, UTC, read in the run (`DAY_FROM_HOUR` to `DAY_UNTIL_HOUR`) |
| `routine_only`            | the `only-hosts` value of `deliver`: routine hosts, spaces between, or `none`                                                                  |
| `held_only`               | the `only-hosts` value of `deliver-held`: held hosts, or `none`                                                                                |
| `held_hosts`, `held_tags` | the gate's own values, handed back to `recheck` unchanged                                                                                      |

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

## `cut`

The hosts are those `deliver` and `deliver-held` report as `settled_hosts` (a host's plan was clean,
or it was applied and the second run changed nothing). The names are read as host names and `mx1`
and `micros1` are refused. For each host: `release_cut.py next-tag`, then `release_cut.py check`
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
recheck and the cut. `test_release_workflow.py` holds `release.yml` to `check_delivery.py release`.
