# check_delivery.py: C4, the environments of the other workflows

C4 fails when another workflow runs a job in the environment the Ansible apply is approved
in (`ansible-hosts`, compared without regard to case), because one approval would then release
both. It reads the `environment` of every other workflow's jobs, as a job key or as the
`with.environment` of a call, as a string or as a mapping's `name`.

An environment named by an expression cannot be read, so it is a finding that names the
expression. There is one exception, and it is one shape only:

```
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
design: it starts on the two schedules of `release_steps.py` and a dispatch with a required
`expedite` input, and on nothing else; it has the five jobs `decide`, `deliver`, `approve`,
`deliver-held` and `cut`, each with the `needs` and the condition the design gives it (no status
function or `||` in the three that must wait; `deliver-held` needs `needs.approve.result == 'success'`);
every job but `cut` runs with the switch output on; `deliver` and `deliver-held` pass `only-hosts` from
`decide`'s outputs alone, an empty one being every host; `decide` and `approve` name no secret, the
two calls name exactly the twelve of the delivery caller, and `cut` names its one App key alone (`RELEASE_APP_PRIVATE_KEY`; the App's id is the plain
constant `TAG_APP_ID` of `release_steps.py`, never a secret) and says plainly, before it mints a token
or cuts, when that key is not set;
no environment but `ansible-hosts` and `ansible-plan` (the calls), `release-approval` (approve) and
`release-cut` (cut) is named; every action is pinned to a commit; a step runs only one of four
fixed commands, never an expression; `TARGET` is `${{ github.sha }}` wherever it is set; no
workflow-level concurrency group. The delivery caller and the release workflow may share
`ansible-hosts`; no other workflow may name it, `release-approval` or `release-cut` (C4).

`check_delivery.py approval --environment E --policies P` judges the answers about
`release-approval`: it exists, has a required reviewer, every reviewer is the `branchleft-admin`
team, and it deploys from `main` alone. The daily probe runs it once delivery is switched on.
