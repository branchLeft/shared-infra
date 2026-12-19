# Comment narrative for `check_delivery.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-12)

```text
Check the caller of the gated apply, and the environment that gates it (ANS-17).

``caller`` reads .github/workflows/ansible-delivery.yml while it exists (it is removed once the switch is on, and that absence is accepted) and fails on anything that
would let a pull request, a schedule or a manual run reach a host, float on a moved
workflow, hand the call any secret but the two it names, pass a push playbook other than the
one fixed here, add a job or a ``needs`` to the one call (the preparation is the reusable
workflow's own first job, so the delivery waits for one runner before its checks, not three),
share an approval with the Pulumi applies, or widen the token. ``environment``
reads the answers of up to four read-only GitHub calls and fails unless the deployment environment
is protected as the reusable workflow assumes, because that workflow cannot read the protection
itself and a missing environment is created unprotected by the first run that names it.
```

## Block 2 (source lines 36-40)

```text
The oldest release of the reusable workflows a caller may pin: the first that declares the
ssh_host_check_keys and ssh_host_apply_keys secrets (the ssh_push_hosts secret, the push-playbook
input, the jump secrets and the shard-timeout-minutes input came before it). A call that passes a
secret or an input the called workflow does not declare fails on GitHub, so a pin below this is a
broken delivery. The drift caller's test imports it: this is its one home.
```

## Block 3 (source lines 53-59)

```text
The one expression C4 reads in an environment name, and it reads this shape alone:
  ${{ needs.<job>.outputs.<name> == '<A>' && '<A>' || '<B>' }}
A and B are plain literals (an ASCII letter or digit first, then letters, digits, dot,
underscore or hyphen), and A is the same literal in the test and in the result, so the
value is A or B and nothing else. Used with fullmatch and in ASCII mode: another operator,
a branch that is not a literal, a third branch, another context (github, inputs, vars),
concatenation, a function call, a nested expression or any text around it does not match.
```

## Block 4 (source lines 135-141)

```text
The removed push delivery skipped its lint and Molecule re-run only when both were true (the
release calls pass no skip input): the preparation (delivery_prepare.py, now removed) found that no file
changed since the last tested delivery is read by any shard, and found a green merge queue run
of this exact commit (merge_group_proof.py). The queue runs the lint and the unit tests, so it
vouches for the lint; nothing needs the containers. The skip input is the boolean true and the
reusable workflow applies that rule itself; anything else the preparation says, a failure
included, re-runs the lint and the shards it selected, or all of them.
```

## Block 5 (source lines 270-274)

```text
    Check the call passes each of its named secrets, by the expression of that name, and no more.

    GitHub reads a job's environment secret in a reusable workflow only for a name the caller
    passes, and the environment's value then replaces the passed one. A name left out resolves empty
    in the called job (the plan found no host while ansible-plan held SSH_HOSTS), so every name the
    workflow declares is passed, as the same-named secret of this repository. Each expression must
    be exactly that, so no name is fed from a differently named repository secret, a way round the
    main-only policy of the environments.
```

## Block 6 (source lines 343-348)

```text
    Return the two environments the one accepted expression names, else None.

    The accepted expression is ``CHOSEN_ENVIRONMENT``: a job output picks between two literals.
    Nothing else is read, so a caller that has to be sure which environment a job releases
    treats None as unreadable.
```

## Block 7 (source lines 356-364)

```text
    Return the environments every other workflow's jobs run in, and what could not be read.

    A job names its environment as a job key or as ``with.environment`` of a call, as a string
    or a mapping's ``name``. A guarded name (ansible-hosts, release-approval, release-cut) counts
    wherever any value of another workflow spells it, trimmed and in any case, or quoted inside
    an expression (``guarded_names``): ``plan-environment``, an env, a matrix. The two callers of
    the gated apply are skipped, and they are the only places that may name it. An expression
    cannot be read, so it is a finding, except the closed shape of ``CHOSEN_ENVIRONMENT``, whose
    two literals are both judged (see the README).

    Named limit: a remote reusable workflow (``uses: org/repo/...@tag``) may run in an
    environment named inside it, and nothing here can see that.
```

## Block 8 (source lines 412-416)

```text
    Return True when the answer lists an enabled protection rule of the reviewer App.

    Fails closed: None (the call was not made), an answer of another shape, a rule that is not
    exactly enabled, or a rule of any other app is not the rule.
```

## Block 9 (source lines 439-447)

```text
    Judge the answers of the environment, branch-policy, secret-list and protection-rule calls.

    A missing environment answers with a body that has no name, and the same goes for a
    branch-policy list of an environment with no branch policy, so a 404 is a finding and
    not a pass. ``secrets`` is None when the caller could not list the secrets.

    Switched off (``delivery_enabled``, read from release_steps.DELIVERY_ENABLED by default),
    the apply must wait: a required reviewers rule or an enabled custom protection rule of the
    reviewer App. ``protection_rules`` is None when that call was not made, and then only the
    reviewers rule counts. Switched on, the environment must make no routine release wait:
    no required reviewers rule, no wait timer (whatever its length) and no enabled custom
    protection rule of any app (``no_wait_findings``); the wait for the owner is in
    release-approval alone, and every answer that cannot be read is a finding. A list answer whose
    total_count is more than the entries it holds is a finding too (a second page, ``page_findings``).
```

## Block 10 (the release workflow rules)

```text
The rules .github/workflows/release.yml is held to. They read the file, never GitHub: the trigger
(the four backstop crons and a dispatch with a required expedite), the six jobs and what each needs, the
condition of each (held equal to its exact text: the switch, the first attempt, a list that is
not empty, and for approve, deliver-held and cut-held the exact results they wait on), what decide
hands on (its six outputs, each its own) and the exact env of each step, the environment of each
(approve in release-approval, the cut jobs in release-cut, the two calls in ansible-hosts and
ansible-plan, decide in none), the secrets each names (decide and approve none, the calls their
twelve, the cut jobs their one key, compared without case), the pinned actions, the only commands a
step may run, and that TARGET is always the commit of the run. The environment names are claimed:
no workflow but the callers of the gated apply may name ansible-hosts, release-approval or
release-cut. Beside the file: the switch may not be on while the push delivery has its push
trigger. The schedule is the four backstop crons and no others.
```
