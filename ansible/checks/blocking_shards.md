# blocking_shards.json: the lock-out container tests

A pull request runs the container tests (harness shards) of the lock-out roles only, and of
those only the ones its changes select (`ci_select.py`, `gate_shards`; the rules are in
`ci_select.md`). `blocking_shards.py split` drops every other selected shard and names each one it
dropped in the discover job's log. Every shard a pull request runs is blocking: the required check,
`Lint and test the Ansible roles`, waits for it and fails with it. There is no advisory kind.

A role that is not on the list has no container test on its pull request: a fault in it is found
when it is applied, or by the scheduled sweep, which runs every shard on `main`, each one blocking
for its own result, up to a day later. To run one role's container tests on a branch first:

```sh
gh workflow run ansible-role.yml --ref BRANCH -f role=ROLE_NAME
```

That run (`.github/workflows/ansible-role.yml`) runs every scenario of the role. It is not the
required check, and it does not count as a sweep for a release. The merge queue runs no shard. A
scheduled run, and a manual run of `ansible.yml`, run every shard.

`blocking_shards.json` is the register of the lock-out shards: the container tests of the
roles whose break can cut the operator or the pipeline off a host. It is one JSON object with
the single key `blocking`: a list of shard ids, sorted, each once, each one a shard that exists
in the tree. A shard id is the name `list_shards.py` gives it: `ansible/roles/ci_jump`, or
`ansible/roles/ci_jump (refusals)` for a second scenario. `blocking_shards.py validate` and
`test_blocking_shards.py` hold those rules; the discover job runs the same checks before it
splits the shards, and fails when the list is bad, which fails the required check.

What the register guards, so a lock-out role is never left half tested:

- `blocking_shards.py split` fails the discover job when a role or pattern is selected and one
  of its listed shards is not. `ci_select.py` selects a role by its directory, so every
  scenario comes with it; this stops a later change to the selector from splitting one.
- `test_ci_select.py` holds that a change to each lock-out role selects every listed scenario
  of it, and that a change to any role or pattern selects its own container tests (a selector
  that drops one turns the test red, whichever role it is).
- `test_blocking_shards.py` fails when a shard of a lock-out role is not listed, and takes any
  new scenario of one of those roles in too. Taking one off needs an owner-approved edit to
  `LOCKOUT_PATHS` in `test_blocking_shards.py` as well as to the list.
- The list decides what a pull request runs, so a shard taken off it stops running there.

A new role or scenario of a role that is not locked out needs no edit here: the sweep runs it,
and no pull request does. A new scenario of a lock-out role must be added to the list, and
`test_blocking_shards.py` fails until it is. A release (`release.yml`) runs no shard (`run-shards-on-delivery: false`), so this
list does not change a release. Nothing
chooses delivery shards any more: `delivery_select.py` keeps only the git helpers the release
checks share (see `delivery_select.md`).
