# check_delivery.py: C4, the environments of the other workflows

C4 fails when another workflow runs a job in the environment the Ansible apply is approved
in (`ansible-hosts`, compared without regard to case), because one approval would then release
both. It reads the `environment` of every other workflow's jobs, as a job key or as the
`with.environment` of a call, as a string or as a mapping's `name`.

An environment named by an expression cannot be read, so it is a finding that names the
expression. There is one exception, and it is one shape only:

```text
${{ needs.<job>.outputs.<name> == '<A>' && '<A>' || '<B>' }}
```

`<A>` and `<B>` are plain literals (an ASCII letter or digit first, then letters, digits,
dots, underscores or hyphens). `<A>` is the same literal in the test and in the result, so the
job runs in `<A>` or in `<B>` and nowhere else. C4 reads both and judges each as if it were
named outright. This is how a Hetzner apply is routed to `production-free` or `production` by
the spend gate. Spaces and tabs may differ where the shape has them.

Every other expression stays a finding: another operator, a branch that is not a literal, a third
branch, a different literal in the test and the result, the `github`, `inputs` or `vars` context,
string concatenation, a function such as `format()`, a nested `${{ }}`, or any text before or
after the expression.

## The release workflow

`check_delivery.py release` (also run by `caller`) holds `.github/workflows/release.yml` to its
design. It starts on a push to `main` alone (no path filter), on exactly the four backstop crons
`SCHEDULE_CRONS` of `release_steps.py`, and on a dispatch with a required `expedite` input, and on
nothing else. It has the eight jobs `decide`, `deliver`, `approve`,
`deliver-held`, `cut`, `cut-held`, `follow-on` and `follow-on-held`, each with the `needs` and the
condition the design gives it. Only the two follow-on jobs hold `actions: write`; neither names a
secret or an environment, and no job sets a cancelling group:
the condition is held equal to the exact text (so a negated or ORed one is red), and it names the
switch output, the first attempt (`github.run_attempt == 1`) and, for the two calls, a list that
is not empty. `deliver-held` needs `needs.approve.result == 'success'`, and so does `cut-held`: a
held host is tagged only after the owner approved in this same run, from the second call's list
alone (it reads nothing of the first call); `cut` never tags a held host. Each job's `name:` is
held equal to `JOB_NAMES` of `release_steps.py`, because `decide` reads an older run's jobs by them.
`decide` hands on exactly its seven outputs, each its own value, and each step is given exactly the
env named for it (a list wired to another list is red). The five jobs that reach a host or a tag
(`deliver`, `approve`, `deliver-held`, `cut`, `cut-held`) also require `changes == 'yes'`: a run
whose every host is already at its target starts only the follow-on, which reaches no host. `deliver` and `deliver-held` pass
`only-hosts` from `decide`'s outputs alone, an empty one being every host. `decide` and `approve`
name no secret, the two calls name exactly the twelve of the delivery caller, and the cut jobs name
one App key alone (`RELEASE_APP_PRIVATE_KEY`, compared without regard to case; the App's id is the
plain constant `TAG_APP_ID` of `release_steps.py`, never a secret). The cut jobs refuse a later
attempt and say plainly, before they mint a token or cut, when the key is not set. No environment
but `ansible-hosts` and `ansible-plan` (the calls), `release-approval` (approve) and `release-cut`
(the cut jobs) is named. Every action is pinned to a commit, a step runs only one of the fixed
commands, never an expression, and `TARGET` is `${{ github.sha }}` wherever it is set. There is no
workflow-level concurrency group. The delivery caller and the release workflow may share
`ansible-hosts`; no other workflow may name it, `release-approval` or `release-cut` (C4).

Two rules read more than the file. The switch (`DELIVERY_ENABLED` of `release_steps.py`) may not be
on beside any other workflow that calls the gated apply and has a `push` trigger: only `release.yml`
may deliver on a push (`other_delivering_callers`). `caller` accepts the absence of
`ansible-delivery.yml` once the switch is on. `release.yml`'s four schedules are the backstop: a
scheduled start, a push or a manual run starts it, and the day window of `release_steps.py` judges
each start. The crons are held equal to `SCHEDULE_CRONS`, so the backstop can only be the one the
arithmetic of `test_release_steps.py` was written for.

`check_delivery.py main-only --name N --policies P` judges that environment N deploys from `main`
alone. The daily probe runs it for `release-cut`.

`check_delivery.py approval --environment E --policies P` judges the answers about
`release-approval`: it exists, has a required reviewer, every reviewer is the `branchleft-admin`
team, and it deploys from `main` alone. The daily probe runs it once delivery is switched on.

`check_delivery.py environment` judges `ansible-hosts`, and what it demands depends on the switch.
Switched on, routine releases must not wait at `ansible-hosts` (the wait for the owner is in
`release-approval` alone), so the environment must hold no required reviewers rule and no enabled
custom protection rule of any app; a rule left there is a finding, because routine releases would
wait for nobody. Switched off, the apply must wait: a reviewers rule or an enabled rule of the
reviewer App. An answer that cannot be read is a finding in both modes. The administrator bypass
and the main-only branch policy are judged in both modes.
