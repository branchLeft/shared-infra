# Comment narrative for `test_ci_apply_environments.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 124-128)

```text
Check jobs that once stood in ci.yml and now stand in a file of their own,
with ci.yml's triggers. Nothing in ci.yml `needs` them. The gate tests that
are about every check job read ci.yml and these files as one list of jobs
(ci_jobs_text); the plan and apply jobs, and the `changes` job they read,
stay in ci.yml and are read from it alone (workflow_text).
```

## Block 2 (source lines 680-685)

```text
A run paused for approval counts as in progress. A workflow-level
group that push runs share would queue a newer apply behind it, and
a cancel on a non-PR run would cancel an apply that had started. The
rule lives in one place, the parsed checker in
test_workflow_concurrency.py, and this calls it on ci.yml: no second
copy of the rule, so no two pins that can disagree.
```

## Block 3 (source lines 1092-1096)

```text
Evaluate a routed `environment:` value the way GitHub does, for the one
shape the workflow uses: `A == 'production-free' && 'production-free' ||
'production'`, where A is the plan job's `apply_environment` output (an
output that was never set is the empty string). Any other shape raises, so
a rewrite of the expression cannot slip past the replay.
```

## Block 4 (source lines 1413-1422)

```text
---------------------------------------------------------------------------
The DNS apply's own environment, and the lint that keeps it that way.

GitHub approves per environment per run: an approval given for the network
apply releases every job waiting in the same environment of that run. A DNS
apply in `production` would therefore be released by an approval the owner
gave for a network change. `production-dns` is the DNS apply's alone, and
its gate accepts a required-reviewer rule only, never the reviewer App's
custom rule that `production` and `production-free` also accept.
---------------------------------------------------------------------------
```

## Block 5 (source lines 1427-1433)

```text
What each apply's gate step may contain, per job:
  environment  the literal environment the gate reads, or None when the job
               is routed and the gate reads ${APPLY_ENVIRONMENT}
  custom_rule  whether the gate may read the reviewer App's custom rule
  bare_eq_ok   whether a numeric `-eq` on an unsanitised count is tolerated
The mail gate's bare `-eq` is grandfathered here and filed as tech debt; it
is not tolerated anywhere else.
```

## Block 6 (source lines 1524-1528)

```text
The DNS plan reads the zone-writing secrets from `dns-plan` (main only,
no reviewer, as `mail-plan`), so: `dns-plan` is the literal environment of
the DNS plan alone; the plan starts on a push to main only, which is what
keeps the main-only policy from ever meeting a branch; the plan is never in
the apply's environment; and no other job names the DNS secrets.
```

## Block 7 (source lines 1902-1910)

```text
---------------------------------------------------------------------------
The tenants stack's plan and apply, and the lint that keeps them gated.

The tenants apply runs in the literal `production`, so the owner reads every
tenants plan: it is never routed to `production-free`, which the reviewer App
answers alone. It waits behind the estate apply because the tenants program
reads the estate stack's outputs. Nothing but these two jobs may hold the
tenants project's token, passphrase or salt.
---------------------------------------------------------------------------
```
