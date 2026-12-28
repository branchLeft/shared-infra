# Comment narrative for `test_workflow_concurrency.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-6)

```text
Pin tests: a pull_request run is grouped per pull request, and only those runs cancel.

Every rule is checked on the parsed workflow, never on its text. The rules, the
parser and the job-group comparison are written up in test_workflow_concurrency.md.
```

## Block 2 (source lines 145-150)

```text
A regex for every value the workflow's group can evaluate to, built from its parts.

Literal text is escaped. github.workflow is the workflow's name, and a run id
or pull request number is a run of digits. A term not known here matches
anything, so the comparison refuses more, never less.
```

## Block 3 (source lines 169-175)

```text
True when the job's literal group is a value the workflow's group can have, ignoring case.

A literal top group is compared as text with casefold(). A top group that
holds expressions is compared with group_template: a job literal that fully
matches it names a group that run or pull request has, so the job waits on
its own run. A sibling that is not a full match, such as `x-mail`, is fine.
```

## Block 4 (source lines 188-192)

```text
None when this concurrency mapping's cancel-in-progress is absent or false, else why not.

The pull_request expression is not allowed here: it is allowed only on the
top-level pull_request block, which top_level_problems checks by equality.
```

## Block 5 (source lines 247-253)

```text
A job never cancels, and never takes the workflow's own group or another workflow's.

The pull_request expression is refused here: a job group every run shares lets
a pull request run cancel a push run, and the per-pull-request group is the
workflow's own group, so the job would wait on its own run. A job literal that
equals another workflow's top-level group queues behind that workflow's runs.
```

The one accepted exception is the Molecule shard job of ansible.yml, as one exact value: a
numbered slot group with `queue: max`. The slots are shared by every run on purpose, to cap how
many runners the shards take together. It never cancels: `queue: max` keeps every waiting shard,
where the default would cancel a waiting one when the next arrives.

## Block 6 (source lines 313-317)

```text
Every rule break in one workflow's text, or [] for a file that passes.

others are the other workflows' top-level groups (from others_for), which a job
literal must not equal.
```

## Block 7 (source lines 1055-1062)

```text
What would let the delivery workflow skip or cancel a delivery; empty when it is as pinned.

The reusable workflow it calls serialises the deliveries: its plan and apply jobs each sit in
a group of their own that never cancels, and a newer push cancels only the lint and Molecule
legs of an older run. A group at the top of this caller would queue every newer run behind a
run that waits for approval, and would drop a queued run when a third arrived, so none is
allowed here. The write-up is in test_workflow_concurrency.md.
```

## Block 8 (source lines 1130-1137)

```text
No workflow cancels an Ansible delivery that waits for approval (owner ruling).

A delivery with a green plan stays waiting until an agent approves it, or rejects it
once a newer run's plan is green (ci_deploy_approve.py --reject-superseded). A push
to main must cancel nothing: a canceller took 27 of 33 green plans away unapproved.
The cancelling workflow is a job holding `actions: write`, so only ci.yml's own plan
jobs (which cancel older ci.yml runs, never a delivery) may hold it.

Two exceptions, both in release.yml and no other file, each held to its exact shape:
- The `approve` job may cancel an older waiting `approve` job (its group is exactly
  `release-approve`, and it is the only job in that group). It reaches no host, and it
  starts only after its own run's `deliver` job ended in success. That needs a green plan
  with no failed host, which the shared gated-apply workflow checks at v1.7.0. So the
  cancel only replaces an approval the owner has not yet given, by a newer release whose
  plan is green. No other job may cancel.
- The `follow-on` and `follow-on-held` jobs may hold `actions: write`, and no other job
  in any file may. Each holds only a checkout and the one step that runs
  `release_steps.py follow-on`, with no environment and no secret. The only actions write
  that script makes is the dispatch that starts a run of release.yml; a test holds that.
  Nothing in it cancels, reruns, rejects or deletes a run.
```

## Block 9 (source lines 1182-1186)

```text
Every place the scripts suite runs has PyYAML, so this module imports.

The suite runs in two ci.yml jobs and in the scripts-tests pre-commit hook.
A place without PyYAML fails at `import yaml` when the suite is discovered.
```
