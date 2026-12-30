# release_gate.py: which hosts a release reaches unasked

`release_gate.py` decides, for a release of one commit, which delivered hosts are applied now,
which are left for the day run, and which wait for the owner. It reads; it applies nothing, writes
nothing to GitHub or a host, and is wired into no workflow. Two commands:

- `release_gate.py split --target <commit> --ref <ref> --window day|night` prints the answer.
- `release_gate.py recheck --target <commit> --ref <ref> --held-tags <value> --held-hosts <value>`
  runs after a wait, with the `held_tags` and `held_hosts` values `split` printed.

`--root` (the checkout, default this repository), `--repo` (default `branchLeft/shared-infra`) come
before the command. The caller gives `gh` a token that can read pull requests. The gate only ever
asks `gh api` for a GET.

**`release.yml` must fetch `main` and all tags before `split`.** `split` reads `main`'s tip and
every host tag from the checkout, as `release_select` and `release_cut` do: a checkout that was not
fetched sees an old tip and old tags, and answers about them. `recheck` does not depend on this: it
reads GitHub itself. A tag that is moved onto another commit (a force push of a host tag) is
stopped only by the tag ruleset (`host release tags`, which `release_cut` checks before it cuts a
tag); `split` reads the tags it is given, and `recheck` only sees a move that happens while the
release waits.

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
`delivered_hosts.json` `delivered` section can appear. `NEVER_HOSTS` is empty: no host is barred
outright, and `mx1` stays held by `ALWAYS_HELD_HOSTS`.

## Where a host goes

A host is held, in either window, when any of these is so; the reason says which:

- it has no usable release tag (`release_select.newest_tag`: none, none on main, tags that do not
  follow one another, a rollback or re-cut);
- some commit from its tag to the target is not the merge, into `main`, of a pull request that
  GitHub says was merged by the owner or the agent App. A pull request the owner merged needs
  nothing more: the owner's merge is the approval. One the agent App merged also needs a standing
  approval of its last push by the reviewer App or the owner, and no owner whose latest review asks
  for changes. A direct push, a commit no pull request names, a pull request merged elsewhere or
  merging another commit, a merger or approver who is anyone else, and a later dismissal or change
  request all hold it;
- an answer needed for either cannot be read, or is not shaped as expected (a missing field, a
  boolean for an id, a review in a state the gate does not know, an error, a timeout, a risk class
  that is not one of the three), or the range is over `MAX_RANGE_COMMITS`.

**Until `NIGHT_AS_DAY_UNTIL` (1 March 2027 00:00 UTC) a night is placed exactly as a day**, so the
two night rules below have no effect before it: no host is left for the day run, and the expedite
holds nothing. A held host stays held, and `GO_LIVE` still holds every changed host. From that
instant the night rules apply.

A host that is not held is judged by window, from `risk_class` per host (`decide_hosts`, the form
of `risk_class.py --host`) over the range from its tag to the target:

- **day**: routine, whatever the class. The owner's merge was the approval.
- **night**: routine only when the class is in `RETURNABLE` (`empty` or `proof`). `unprovable`
  goes to `later_hosts`, which the day run takes and nobody is asked about.
- **night, attended expedite** (`split --expedite`, passed by `release_steps.py decide` for a manual
  run not started by the bot's token before `NIGHT_EXPEDITE_UNTIL`): `ops1` and `edge1` with commits since their tag
  are held, whatever their class, so the owner's approval may release them. Every other host keeps
  the night rule above, and an `ops1` or `edge1` already at its target stays routine. The expedite
  lasts until `NIGHT_EXPEDITE_UNTIL` (1 March 2027 00:00 UTC) and does not apply to a follow-on.

A host already at the target has an empty range and is routine: the plan still runs, so drift is
healed. Except an always-held host, which is held (below).

**mx1 is always held.** Its delivery is the owner's approval, so every release decision for it is
held, whatever its class, its window, its tag, or whether it is at its target. `ALWAYS_HELD_HOSTS`
rewrites each decision for it to held and keeps its state; the reason says every change to the host
waits for the owner. At its target the reason is the at-target detail followed by the owner's
sentence, and `release_steps.py` reads that sentence back: a run where mx1 is the only held host and
it is at its target, and every other host is at its target, is unchanged. Any other held reason for
mx1 is a change. `refuse_unheld_always` refuses any run that leaves mx1 anywhere but held: the lock
behind the rewrite.

`GO_LIVE` in `go_live.py` (False in the committed tree, owner-only) is the one switch for go-live.
While it is True, `place_by_window` sends every host with changes to held, in both windows, so the
owner approves each release at `release-approval`; the gate never routes such a host to routine or
later. `release_steps.py` derives `NIGHT_DELIVERY` from it (`not GO_LIVE`).

## Who counts

One constant each, with the reason in a comment in the code: `OWNER_ACCOUNTS` (the two owner
accounts, who merge and approve), `AGENT_APP` (merges everything that is not the owner's),
`REVIEWER_APP` (approves). An actor matches by numeric id and type, never by login: a renamed or
taken-over login is not another account, and a user named like a bot is not the bot.
`github-actions[bot]` is in neither set: a workflow on a branch can approve a pull request, so its
approval proves nobody looked.

Checked against how `main` is protected and who merges, read live: its ruleset allows squash only,
needs a signed, linear history, one approving review on the last push and code-owner review, and
has a merge queue. Across the last sixty merged pull requests `merged_by` was always an owner
account or the agent App, never `github-merge-queue[bot]`: the API names whoever enqueued. If it
ever names the queue's bot, those hosts are held, not released: the safe direction, and one new
constant to add if the owner accepts it.

## The target

`split` refuses (exit 1, a message on standard error, nothing on standard output) unless the ref is
`refs/heads/main` and the target is a full commit id on main: either the tip of
`refs/remotes/origin/main`, or an ancestor of it (`_check_on_main`). A commit off main is refused.
The ref, commit and on-main rules are `release_cut`'s own (`_check_ref`, `_check_commit`,
`_check_on_main`).

Why an ancestor is safe. A run is started on a commit that was main's tip when it began; main can
move on before `decide` reads it, and refusing then (the old tip-only rule) dropped the merge
until the next start. Accepting an ancestor delivers the run's own commit, which is still on main,
and the follow-on starts a run of the newer tip. Nothing downstream can apply a commit that is off
main or older than a host's floor: a pull host refuses a commit that is not an ancestor of main it
fetched, and one older than its last applied commit (`pull_trigger.py`, `require_ancestor_of_main`,
`RollbackError`); the gated apply applies only the commit it planned; `demo1` takes the run's
checkout's main, which contains the target. So a target behind the tip can at worst make a host
refuse with a red run, never a wrong commit reaching it.

## recheck

After a wait, `recheck` reads GitHub, never the checkout (so a checkout that was not fetched cannot
pass it): main's ref, the compare of the target with it, and the newest tag of each held host
(following annotated tag objects to their commit). It refuses, with nothing on standard output, if:

- any of that cannot be read, or is not shaped as expected;
- the target is no longer on `main` (the compare is not `identical` or `ahead`: main was rewritten,
  or the target never was on it);
- a held host's newest tag (`name@commit`, or `none`) differs from what `split` printed;
- `--held-tags` or `--held-hosts` is not read whole (a pair twice, an empty value, a host that is
  not delivered), or they do not name the same hosts, so a `none` cannot stand in for hosts that
  are held.

It does **not** refuse because `main` moved on: a target behind main's tip still applies safely,
from the code that applies it:

- A pull host fetches main itself and refuses a commit that is not an ancestor of what it fetched
  (`pull_trigger.py`, `require_ancestor_of_main`) or that is older than its own floor, the last
  commit it applied (`RollbackError`). A later tip changes neither.
- The gated apply says so in so many words: if main has moved on since the plan, the planned commit
  still applies, and the host is the authority on order. It applies the run's own commit
  (`github.sha`), and refuses to apply unless that is the commit it planned.
- `demo1` is sent the sender's word for main's tip: the bundle carries the run's checkout's
  `refs/remotes/origin/main`, which the host takes as main. The run checked out when the target
  was main's tip, so the target is that tip or behind it and passes the ancestry rule whatever main
  is now, and the host's floor rule is the same as a pull host's. Nothing about the host needs the
  real tip.

It prints `recheck=ok` otherwise.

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
printed, `github-actions[bot]` accepted as approver, an unknown merger or approver accepted, an
owner's merge not counted as the approval, a missing approval accepted, an approval of an older head
accepted, a dismissal ignored, an owner's standing change request ignored, an unknown review state
let through, actors matched by login, a commit with no pull request accepted, an untagged host
routine, an unreadable answer let through, an unprovable host routine at night, a barred host
added, an always-held host routine, a target off main accepted by `split`, a ref that is not main accepted by `split`, and, for `recheck`: a changed tag
ignored, main moving on refused, a target off main accepted, an unreadable remote let through, a
`none` that hides held hosts accepted, and a ref that is not main accepted. `RealClassifier` runs
the real `risk_class` over a small tree with a locked role. The suite runs in the checks leg of
`ansible.yml`.
