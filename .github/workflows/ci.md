# ci.yml: guardrails and deploy pipelines

The narrative that used to sit above the jobs in `ci.yml`. The file keeps a
pointer beside each block; the rules live here.

## Guardrails for the credentialed jobs

`ci.yml` type-checks every Pulumi program on every pull request, and applies the
CI-owned stacks on every push to `main`, each through a plan job whose output a
human approves before the paired apply job runs.

The four stack-config validation jobs (the edge Caddy config, the monitoring,
nextcloud1 and control-plane stacks) are in `ci-config-validate.yml`, with the
same triggers, permissions and concurrency as `ci.yml`. No plan or apply job
`needs` any of them, which is what lets them live in a file of their own; every
job keeps its name, so the required checks are matched as before.

The GCP edge program that used to live at the repository root (`edge.ts` and its
deploy-plan/deploy-apply jobs) is gone: the GCP estate was destroyed 2026-09-13
and the program was removed once it described infrastructure that no longer
existed. What is left is Hetzner-native: the mail stack, the `hetzner/` network
and estate stacks, the DNS stack and the tenants stack. The guardrails below are
unchanged for them.

1. Anything credentialed runs only on `push` to `main`, a reviewed, merged
   commit. Pull requests get type-check only, and no credentials of any kind.
2. Hetzner has no Workload Identity Federation equivalent, because its API
   accepts a bearer token and nothing else. So each stack's token is scoped to
   one hcloud project and one pipeline (`hetzner/RUNBOOK-new-stack.md` section 7),
   a trade doc 14 section 3.5 records deliberately.
3. A preflight parses the real `pulumi preview` plan for this exact run and
   aborts before `pulumi up` if it would destroy protected infrastructure
   (`scripts/assert-no-hetzner-deletes.py`).
4. Every apply job declares an `environment` and a concurrency group. The
   environment's protection rule is what pauses the apply until the plan job's
   summary has been read and approved. The delete guard catches the destruction
   class mechanically; the reviewer catches the plan that is green,
   non-destructive and still wrong. An environment with no protection rule pauses
   nothing and says nothing, so verify the rule via the API before trusting the
   gate. The mail apply is in its own environment, `production-mail`, and the DNS
   apply is in its own, `production-dns`, so no approval meant for another stack's
   apply can release either (GitHub approves per environment per run). The mail
   and DNS plan jobs each have a main-only environment with no reviewer
   (`mail-plan`, `dns-plan`) that holds their credentials, and so do the
   network, estate and tenants plans (`network-plan`, `estate-plan`,
   `tenants-plan`; the tenants preview's plan and the state rewrap's inspect
   job share `tenants-plan`).
5. The apply job re-runs preview and the guard immediately before `pulumi up`:
   what was approved and what is applied can diverge only inside one run's window,
   and never past the guard.
   Every `pulumi up` job runs the deploy-order action first: it fails the job when a
   newer commit's run of the same deploy has already begun, so a job that queued late
   cannot put an older commit back. Going back to an older commit on purpose is a
   revert on main.
6. The two Hetzner applies are routed by the spend gate (github-workflows'
   `spend-gate` action). A plan whose every change is a free resource type runs
   its apply in `production-free`, which only the reviewer App's protection rule
   answers. Every other plan, and any plan the gate could not read, runs in
   `production`, where the owner approves. Only the exact string `production-free`
   selects the free environment, the apply re-gates its own preview before
   `pulumi up`, and the apply refuses an environment without a rule. The mail apply
   is never routed: it stays in `production-mail`, and the DNS apply is never
   routed either: it stays in `production-dns` (`scripts/choose-apply-environment.py`,
   `scripts/test_ci_apply_environments.py`).

## The tenants stack

`hetzner-tenants-plan` and `hetzner-tenants-apply` deliver
`branchleft-hetzner-tenants` (`hetzner/tenants/`: the tenants project's network,
edge-t, db-t1 and app-t1), with the guardrails above. What differs from the
estate pair, and why:

- It waits behind the estate apply, and so behind the network's: the program
  reads `edge1PublicIpv4` from the estate stack, and edge-t's one SSH source is
  set from it. The plan lists all four of those jobs in `needs`, because a failed
  network plan leaves both estate jobs skipped. The `changes` filter names the
  estate's own inputs for the same reason: an estate change that moves edge1's
  address must re-plan the tenants stack. The tenants runbooks are not inputs.
- Its apply is never routed. It runs in the literal `production`, so the owner
  approves every tenants plan, and the apply's gate reads `production` alone
  (a required-reviewer rule, or the reviewer App's custom rule). The spend gate
  is not run for it.
- Its credential scope is written down in the plan and apply jobs' `env:`: the
  tenants project's own Hetzner token (`HCLOUD_TOKEN_TENANTS`, Read and Write on
  that project alone), this stack's passphrase
  (`PULUMI_PASSPHRASE_HETZNER_TENANTS`; its salt is read from the stack's state
  at run time by the "Restore the stack's encryption salt" step), and the
  state bucket's Object Storage key, which it shares with the estate (one
  backend, pinned in `hetzner/tenants/Pulumi.yaml`). Only these two jobs name the
  tenants secrets (pinned by `scripts/test_ci_apply_environments.py`,
  `tenants_violations`), and the plan reads them from its own `tenants-plan`
  environment, as the network and estate plans do from `network-plan` and
  `estate-plan`.
- It has no pull-request plan, for the reason in the next section.

## The release-records stack

`hetzner-release-records-plan` and `hetzner-release-records-apply` deliver
`branchleft-hetzner-release-records` (`hetzner/release-records/`: one private, versioned
Object Storage bucket for the signed release records, and its access policy), with the
guardrails above. What differs from the tenants pair, and why:

- It reads no other stack. It still waits behind the tenants apply, and so behind the
  estate's and the network's, because its apply waits in the same `production`
  environment as theirs and one approval releases every job waiting in an environment
  for a run.
- Its apply is never routed. It runs in the literal `production`, so the owner approves
  every plan: the spend gate does not class an object storage resource as free, and
  changing a bucket's settings is on the owner's never-list. The spend gate is not run.
- It holds no Hetzner Cloud token. Its credential scope, written in the plan and apply
  jobs' `env:`, is six repository secrets (`PULUMI_PASSPHRASE_HETZNER_RELEASE_RECORDS`,
  `RELEASE_RECORDS_BUCKET_ADMIN_ACCESS_KEY_ID`, `RELEASE_RECORDS_BUCKET_ADMIN_SECRET_ACCESS_KEY`
  and the identifiers `RELEASE_RECORDS_ADMIN_KEY`, `RELEASE_RECORDS_WRITER_KEY` and
  `RELEASE_RECORDS_READER_KEY`) and the state bucket's Object Storage key it shares with
  the estate. The plan reads them from its own `release-records-plan` environment (main
  only, no reviewer). Only these two jobs name the secrets, pinned by
  `scripts/test_ci_apply_environments.py` (`release_records_violations`).
- The stack also declares the wedding website's private bucket (`hetzner/weddingWebsiteBucket.ts`)
  while the repository variable `WEDDING_WEBSITE_GATE_KEY` is set. The value is a key's
  identifier, not a secret; with none the bucket is not declared.
- Its stack has no committed config file. Both jobs set the five configuration keys the
  program reads from those secrets, each on standard input, after the salt is read from
  the state. The plan creates the stack when, and only when, the state lists none and an
  export of it fails; the apply never creates one.
- The delete guard also protects the bucket and its versioning (`aws:s3/bucket:Bucket`,
  `aws:s3/bucketVersioning:BucketVersioning`).
- The apply ends with a read-back: a preview that first refreshes every resource from
  the live bucket and fails on any difference from the program, because Hetzner can store
  something other than what was sent.
- The keys are not made here: Hetzner has no API for projects or S3 keys, and the
  writer's and the reader's secret keys are never held by this pair.

## The promotion-ledger stack

`hetzner-promotion-ledger-plan` and `hetzner-promotion-ledger-apply` deliver
`branchleft-hetzner-promotion-ledger` (`hetzner/promotion-ledger/`: one public-read,
non-listable, versioned Object Storage bucket for the signed promotion ledger, and its
access policy), with the guardrails above. It is the release-records pair's twin, and
differs from it in four ways:

- It waits behind the release-records apply (and so behind the tenants', the estate's
  and the network's), for the reason the release-records pair gives: one approval
  releases every job waiting in the `production` environment for a run.
- Its credential scope is five repository secrets
  (`PULUMI_PASSPHRASE_HETZNER_PROMOTION_LEDGER`, `PROMOTION_LEDGER_BUCKET_ADMIN_ACCESS_KEY_ID`,
  `PROMOTION_LEDGER_BUCKET_ADMIN_SECRET_ACCESS_KEY` and the identifiers
  `PROMOTION_LEDGER_ADMIN_KEY` and `PROMOTION_LEDGER_WRITER_KEY`), read from its own
  `promotion-ledger-plan` environment (main only, no reviewer). It has two principals, the
  writer and the operator, and no reader. Only these two jobs name the secrets, pinned by
  `scripts/test_ci_apply_environments.py` (`promotion_ledger_violations`).
- The delete guard's protected types already cover its bucket and versioning
  (`aws:s3/bucket:Bucket`, `aws:s3/bucketVersioning:BucketVersioning`); its self-test names
  the ledger bucket's URNs too.
- The apply's read-back compares the live bucket, including the anonymous-read policy,
  with the program. The anonymous and writer probes are kept by hand
  (`hetzner/RUNBOOK-promotion-ledger-bucket.md`, Part 4).

## Why there is no preview job on pull requests

There is deliberately no `pulumi preview` job on pull requests. It is the obvious
next step, but it means handing credentials to a job running unmerged code, and a
bearer token would work from anywhere, which makes the risk live rather than
blocked. The plan-then-approve split above is the compensating control: no plan
applies unread.

## Deploy pipelines

Each stack gets a plan job and an apply job: the plan job writes the real
`pulumi preview` plan for this exact commit to its job summary, and the apply job,
gated by its environment's protection rules (`production`, `production-mail` for
the mail stack alone, or `production-dns` for the DNS stack alone), runs only
after the plan has been read and approved. The apply job re-runs preview and the
delete guard itself, so the approved window can never smuggle a plan past the
gate.

`changes` decides which of the four pairs even start: a push that touches none of
a stack's own inputs skips that stack's plan, and its apply with it. A job that
`needs` a skipped dependency inherits the skip by default, so nothing downstream
has to repeat the condition. None of these eight jobs are required-status-check
contexts (checked against this repo's ruleset before this filter was written), so
a skip here can never satisfy a branch-protection gate; it only decides whether an
apply gets queued at all.

A second, finer skip: each plan job that ran also outputs `has_changes`, and its
apply job's `if:` skips only on an explicit `'false'`. A plan that changes nothing,
stack outputs included, skips its apply, so no approval is asked for it and the
run graph shows the apply skipped; the plan job's summary says so on its first
line. An unset output does not skip, and a plan job that was skipped or failed
still skips its apply (the implicit `success()` of an `if:` with no status
function). The shared plan-has-changes action computes it and fails closed: only a
plan that parsed and is wholly `same` is `false`. It reads `preview.json` and a
saved update plan (a second preview, in its own step), because `preview.json`
cannot show an outputs-only change. The environments, their reviewers and the
ungated-environment refusal are untouched: only when the gate is asked changes.

A wrong filter, a path that feeds a stack's plan but isn't listed here, produces a
skip with no red anywhere, which would be worse than the unread-approval habit
this exists to fix. The lists in `changes` are traced against each program's
actual import graph, not guessed, and kept coarse on purpose: a whole dependency
directory such as `hetzner-host/**` rather than the individual files inside it,
because a coarse filter's failure mode is an unnecessary plan and a precise one's
is a missed apply.

Three things the machinery cannot enforce, on the approver:

- Approve each queued apply individually, with its own plan summary open. The
  pending-deployments screen offers a multi-select approve, and using it signs off
  plans nobody read.
- The environment rule itself lives in repo settings. Each apply job's first step
  verifies via the API that its environment pauses it and fails the apply if not,
  so an unconfigured gate is a red run, not a silent unattended apply.
  `production-mail` and `production-dns` must each have a required-reviewer rule
  (the DNS gate accepts nothing else, so the reviewer App's custom rule can never
  release a DNS apply). `mail-plan` and `dns-plan` must have a main-only branch
  policy and no reviewer, and `dns-plan` and `production-dns` each hold the three
  DNS secrets. `production` may have a required-reviewer rule or an enabled custom
  deployment protection rule of the reviewer App (integration id 5090756).
  `production-free`, which only a plan the spend gate reads as free reaches, needs
  that App rule: a plan job routes to it only while the rule is there, and the
  apply checks again.
- A newer push run cancels older runs of this workflow still `waiting` for
  approval, from each plan job (the step after its checkout, which the script it
  runs needs on disk). The workflow-level group does not do this job. It is keyed
  on the run id for every push, so no push run queues behind a run paused for
  approval, and its cancel-in-progress is false for every such run (pinned by
  `scripts/test_workflow_concurrency.py`).

### Rolling a stack back

A dispatch of `ci.yml` from `main` plans and applies one stack at one commit, through the same
gates and approval as a push:

```sh
gh workflow run ci.yml --ref main -f stack=<stack> -f commit=<sha> -f allow-older-commit=true
```

`stack` is one of the eight `changes` outputs, and `commit` must be on `main`. Set
`allow-older-commit` only for a commit older than the head of `main`; it is off by default. The
program at `commit` is planned and applied as it was, not reverted, so read the plan closely
before approving: an older program deletes whatever was added since. Ansible releases do not use
this.

A person approves every rollback: `ci_deploy_approve.py` does not approve a dispatch run, so a
dispatch never uses `production-free`, even for a free plan. The checks that run on a dispatch
test the head of `main`, not the named commit, which passed them on its own push. A dispatch cancels older push runs of the same stack that are still waiting for approval.
`tenants-preview.yml` applies the head of `main`, not a named commit, so a run of it puts the
newer tenants version back over a tenants rollback.

A rollback does not last by itself. An apply of `main`'s head that is still waiting, or is
re-run later, puts the rolled-back change back. Reject any waiting apply first, do not re-run
one afterwards, and revert the change on `main` before the next merge to that stack.

### Planning the tenants stack on demand

`tenants-preview.yml` is a plan job and an apply job for the tenants stack that start
only by `workflow_dispatch` (Actions tab, "Run workflow", on `main`). They are not in
`ci.yml`: the jobs here run on a push to main only, and the shared no-op gate check
refuses an `||` or a missing push operand in them, so a manual trigger cannot join
them. A dispatch starts none of `ci.yml`'s jobs. Both jobs run on `main` only, the apply
waits in `production` for the owner, and a no-change plan skips it. Each step is the
step `ci.yml`'s tenants jobs run, pinned equal by `scripts/test_tenants_preview_workflow.py`.

### Drift check of the Pulumi stacks

`pulumi-drift-check.yml` runs nightly (04:23 UTC) and on a manual run from `main`. It asks, for
the mail, network, estate, dns, tenants and media stacks, what `pulumi preview --refresh` of the head of
`main` would change, so a running system that differs from its code is noticed without anyone
looking. The refresh reads each resource from the provider, so a change made by hand or by another
tool shows up as a change. It applies nothing and has no apply environment; guardrail 1 is widened
to this one scheduled read, on the default branch only.

Each stack has a job of its own, a copy of that stack's plan job up to its preview: the same plan
environment (`mail-plan`, `network-plan`, `estate-plan`, `dns-plan`, `tenants-plan`, `media-plan`, each
with no reviewer and deployments from `main` only), the same credentials and working directory, and
no other. `scripts/test_pulumi_drift_check_workflow.py` pins all of this to `ci.yml`. The
release-records stack is left out: its plan job sets configuration, can initialise the stack and
holds the bucket administrator's key. The media stack's job sets the same configuration, on the
runner's stack file only, but it never initialises a stack: with no production stack in the state it
fails, because the media plan job creates that stack. The media job is the only one the workflow
test lets run `pulumi config set`.

A check never shares a concurrency group with an apply. GitHub keeps one pending run per group and
replaces an older pending run with a newer one, so a check in an apply's group could cancel a
pending apply. Each stack job has a group of its own (`pulumi-drift-<stack>`, never cancelling), and
the workflow test refuses any drift group that equals a group of `ci.yml`, `tenants-preview.yml` or
`tenants-state-rewrap.yml`. What keeps a check off a stack with an apply in flight is the `guard`
job instead. It holds no credential and only `actions: read`, and reads the Actions API for a
queued, waiting or running apply of each stack (a `ci.yml` push run, and for tenants also
`tenants-preview.yml` and the re-key of `tenants-state-rewrap.yml`). A stack with one is `SKIPPED`
and no pulumi command runs for it. A run that has not yet listed the stack's apply job counts as
in flight, because it may still apply. A read of the API that fails, or a page that is not whole,
makes the stack `UNREADABLE`, never `SKIPPED`.

The state is fingerprinted (a hash of a read-only export, never kept) before and after the
previews, and a difference makes the stack unreadable, so a preview that wrote state, or an apply
that began after the guard read, would be seen. The verdict of a stack, by
`scripts/pulumi_drift_verdict.py`:

- `CLEAN`: the preview succeeded, the state did not change, and the engine lists no step that
  creates, updates, replaces or deletes a resource. The shared `plan-has-changes` action's answer is
  then a note in the `Why` cell, not a verdict: a plan shape it does not understand is not drift.
  The preview cannot say which output differs (a new state holds none), so an output difference is
  seen only as that note.
- `DRIFT`: a create, update, replace or delete is listed (the `Why` cell names the resource, its
  type, and the names of the properties that differ), or, for `network` and `estate` only, which
  other stacks read through a StackReference, `plan-has-changes` says a change and no step shows one:
  the saved plan names the changed outputs, and it is drift only when one of them is an output another
  stack reads. The reason names it. Otherwise the `Why` cell lists the outputs and says no other stack
  reads them.
- `SKIPPED`: the guard found an apply or state change for the stack in flight. The overview names the
  run it deferred to. Not red.
- `UNREADABLE`: the preview failed or reported an error diagnostic (its first line is shown), the state
  could not be fingerprinted or changed during the check, the guard could not read the API, or the
  job ended before it gave a verdict. This is red, never clean.

The `overview` job prints one table (stack, verdict, changes by operation) and is red unless every
stack is `CLEAN` or `SKIPPED`. A red scheduled run is the signal: the workflow files no issue and
holds no write permission, as for the Ansible drift check. The tables hold operation names and
counts only, and the `Why` column names what a drift lists: each resource's type and name, and the
names (never the values) of the properties that differ. A resource name is printed only
as plain characters; anything else is `?`. The first line of a preview error diagnostic is shown
for a failed preview, cleaned and cut at 120 characters, with an address, a mail address and a
secret-shaped run replaced by `?`. The line is not value-free: other text of the error is printed.

Reading a red run: open the stack's own job summary, or the overview's `Why` cell. A stack with a
change merged and waiting for its apply approval is `SKIPPED` while that run waits, not `DRIFT`;
once the apply has finished, the next night's check compares the running state with the code. An
`UNREADABLE` whose `Why` says a step of a kind the check does not know, or that the change summary
does not count the steps, is a preview the check could not read in full, not a change. The first night after this
check was added may be red on network and estate, where the shared action's `true` with no changing
step is DRIFT, because the shared action has never read a preview taken with `--refresh`: read each
stack's job summary for the action's reason line, which names what it did not recognise.
