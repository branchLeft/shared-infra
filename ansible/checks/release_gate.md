# release_gate.py: which hosts a release reaches unasked

`release_gate.py` decides, for a release of one commit, which delivered hosts are applied now,
which are left for the day run, and which wait for the owner. It reads; it applies nothing, writes
nothing to GitHub or a host, and is wired into no workflow. Two commands:

- `release_gate.py split --target <commit> --ref <ref> --window day|night` prints the answer.
- `release_gate.py recheck --target <commit> --ref <ref> --held-tags <value>` runs after a wait.

`--root` (the checkout, default this repository), `--repo` (default `branchLeft/shared-infra`) come
before the command. The caller fetches `main` and the tags just before it asks, and gives `gh` a
token that can read pull requests. The gate only ever asks `gh api` for a GET.

## The answer

Every line is `key=value`, so the output can be appended to a workflow's output file:

```
routine_hosts=a,b       hosts to apply now
later_hosts=c           hosts left for the day run (night only; always none by day)
held_hosts=d            hosts that wait for the owner
held_tags=d=none        each held host's newest tag, to hand back to recheck
reason_a=routine: ...   one line per delivered host, none missing
```

A list with no host prints the reserved word `none`, never an empty value: downstream, an empty
`only-hosts` means every host. A reason is one printable line, so nothing a GitHub answer holds can
start another output line. A host address is never read or printed. Only the hosts of
`delivered_hosts.json` `delivered` section can appear; `mx1` and `micros1` never can: a second lock
(`NEVER_HOSTS`) refuses the run, with no list, if either is among the hosts or the answer.

## Where a host goes

A host is held, in either window, when any of these is so; the reason says which:

- it has no usable release tag (`release_select.newest_tag`: none, none on main, tags that do not
  follow one another, a rollback or re-cut);
- some commit from its tag to the target is not the merge, into `main`, of a pull request that
  GitHub says was merged by the owner or the agent App and approved, on its last push, by the
  reviewer App or the owner. A direct push, a commit no pull request names, a pull request merged
  elsewhere or merging another commit, a merger or approver who is anyone else, and a later
  dismissal or change request all hold it;
- an answer needed for either cannot be read, or is not shaped as expected (a missing field, a
  boolean for an id, an error, a timeout, a risk class that is not one of the three), or the range
  is over `MAX_RANGE_COMMITS`.

A host that is not held is judged by window, from `risk_class` per host (`decide_hosts`, the form
of `risk_class.py --host`) over the range from its tag to the target:

- **day**: routine, whatever the class. The owner's merge was the approval.
- **night**: routine only when the class is in `RETURNABLE` (`empty` or `proof`). `unprovable`
  goes to `later_hosts`, which the day run takes and nobody is asked about.

A host already at the target has an empty range and is routine: the plan still runs, so drift is
healed.

## Who counts

One constant each, with the reason in a comment in the code: `OWNER_ACCOUNTS` (the two owner
accounts, who merge and approve), `AGENT_APP` (merges everything that is not the owner's),
`REVIEWER_APP` (approves). An actor matches only when login, id and type all agree, so a taken-over
login or a user named like a bot is not one. `github-actions[bot]` is in neither set: a workflow on
a branch can approve a pull request, so its approval proves nobody looked.

Checked against how `main` is protected and who merges, read live: its ruleset allows squash only,
needs a signed, linear history, one approving review on the last push and code-owner review, and
has a merge queue. Across the last sixty merged pull requests `merged_by` was always an owner
account or the agent App, never `github-merge-queue[bot]`: the API names whoever enqueued. If it
ever names the queue's bot, those hosts are held, not released: the safe direction, and one new
constant to add if the owner accepts it. Each pull request merged since is also approved by the reviewer
App, with the owner's approval beside it where the owner merged.

## The target

`split` and `recheck` refuse (exit 1, a message on standard error, nothing on standard output) unless
the ref is `refs/heads/main` and the target is the full id of `refs/remotes/origin/main`, main's
tip. The ref and tip rules are `release_cut`'s own (`_check_ref`, `_check_commit`, `_rev_parse`).

## recheck

After a wait the held hosts' newest tags are read again. It refuses if the target is no longer
main's tip, if the `--held-tags` value is not read whole (a pair twice, a host that is not
delivered, an empty value), or if any held host's newest tag (`name@commit`, or `none`) differs
from what `split` printed. It prints `recheck=ok` otherwise.

## Reuse

`release_select.newest_tag`, `tag_commits`, `history_of`; `risk_class.decide_hosts` and its
`EMPTY`, `PROOF`, `SEVERITY`; `release_cut.read_delivered`, `parse_tag`, `MAIN_REF`,
`MAIN_TIP_REF` and the ref, commit and tip checks; `delivery_select.git`. The list of delivered
hosts is `delivered_hosts.json`, read from the checkout.

## Tests

`test_release_gate.py` builds a throwaway repository that stands for `main` (tags on three hosts, one
tag on a commit main does not contain, one host untagged) and fake GitHub answers, and runs the
gate against scenarios of each rule. The sabotage tests break one mechanism at a time and require
every scenario resting on it to go red, naming it, then green on the real code: the empty list
printed, `github-actions[bot]` accepted as approver, an unknown merger accepted, an unknown
approver accepted, a missing approval accepted, an approval of an older head accepted, a dismissal
ignored, a commit with no pull request accepted, an untagged host routine, an unreadable answer let
through, an unprovable host routine at night, `mx1` or `micros1` added, a target that is not main's
tip accepted, and a recheck that ignores a changed tag. `RealClassifier` runs the real `risk_class`
over a small tree with a locked role. The suite runs in the checks leg of `ansible.yml`.
