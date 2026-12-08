# blocking_shards.json: the lock-out container tests

Every container test (harness shard) a pull request runs is blocking: the required check,
`Lint and test the Ansible roles`, waits for it and fails with it. There is no advisory
kind. A pull request runs the shards of the roles and patterns it changed, those that name
them and those that read a changed file outside `ansible/` (`ci_select.py`, `gate_shards`;
the rules are in `ci_select.md`), and nothing else. A change to a file that decides what
every role is held to (the harness, the lock, the lint config, the workflow, the checks files
the shards read) runs the lint and the unit tests on a pull request and no container test:
the scheduled sweep runs every shard on `main`, each one blocking for its own result, and
finds a fault in a role the pull request did not touch. The merge queue runs no shard, as
before. A scheduled or manual run treats every shard as blocking.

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
- A shard goes on the list by a reviewed pull request that cites the failing run that
  tripped it.

A new role or scenario needs no edit here: it is a shard, it runs when its role changes, and
it blocks. The delivery workflow (`ansible-delivery.yml`) runs the harness before it applies
anything over the roles `delivery_select.py` names, which is every role unless the diff says
fewer (`delivery_select.md`); this list does not change that run, and neither does the
selection of a pull request, because the delivery reads `select()`, not `gate_shards()`.

The split step still prints the `advisory` and `advisory_matrix` outputs, always empty, and
accepts `--summary-file`, only because the workflow still names them; the change that
removes the advisory job from the workflow removes both.
