# copy_secrets_to_environments.py

A one-off. It copies this repository's `ANSIBLE_*` and `SSH_JUMP*` Actions secrets into the
main-only environments `ansible-plan` and `ansible-hosts`, under the names the delivery and
drift callers now read, so the owner does not paste each value by hand. It is the shared-infra
copy of the one-off in branchLeft/ghost-platform, and the mechanism is the same. GitHub never returns a secret's
value and has no copy call, so the only copier is a run that reads each value as
`${{ secrets.NAME }}` and writes it back under the environment. The workflow
`copy-secrets-to-environments.yml` runs it. The removal pull request deletes both, this
file, the test, the requirements file and the CI workflow that tests them.

## What it does

0. Before it reads, creates or writes anything, it checks that every mapped source secret is
   non-empty in the run. If any is empty (unset in this repository, or not passed), it prints
   `REFUSED: source secret empty in this run: <names>; nothing written`, naming each one, and
   ends red. A dry run does the same. Names are printed, never values.
1. Refuses to run unless the event is `workflow_dispatch`, the ref is `refs/heads/main` and
   the repository is the expected one. The workflow's job has the same `if`.
2. For each environment in the map, reads it. If it is missing, it is created with a custom
   deployment branch policy and the one policy `main` (branch), then read back.
3. An environment that already allows `main` alone is left as it is: no PUT on it. One whose
   `deployment_branch_policy` is null (any branch may deploy) is tightened to custom policies
   allowing `main` alone. The PUT replaces the protection rules, so the script reads the
   reviewers, wait timer, prevent-self-review and admin-bypass flags first and sends them again
   unchanged, adds the `main` policy, then reads the environment back and fails, writing no
   secret to it, if a reviewer or the wait timer was lost. If a reviewer cannot be read back
   into the PUT it is left alone and refused. An environment whose policy is set but is not
   `main` alone (a human chose it) is refused, never rewritten, and gets no secret.
4. For each mapped secret, reads the value from the run's environment, fetches the
   environment's public key, seals the value as a libsodium sealed box and PUTs it under its
   target name. Every source is known to be non-empty by then.
5. `--verify` (the workflow's last step) lists each environment's secret names and fails if a
   mapped name is missing.

With `DRY_RUN` anything but `false` (the workflow's `dry_run` input, default true) it only
reads, and prints what it would create, restrict (`would restrict <environment> to main`, which
does not fail the run) and set.

The map is `PLACEMENTS` at the top of the script: source name, target name, environments.
The reusable workflows of branchLeft/github-workflows (v1.4.0) read their `ssh_*` secrets from
the environment, without regard to case, so six repository secrets change name:

| Source (repository secret) | Target (environment secret) | `ansible-plan` | `ansible-hosts` |
| -------------------------- | --------------------------- | -------------- | --------------- |
| `ANSIBLE_HOSTS`            | `SSH_HOSTS`                 | yes            | yes             |
| `ANSIBLE_KNOWN_HOSTS`      | `SSH_KNOWN_HOSTS`           | yes            | yes             |
| `ANSIBLE_PUSH_HOSTS`       | `SSH_PUSH_HOSTS`            | yes            | yes             |
| `SSH_JUMP_HOST`            | `SSH_JUMP_HOST`             | yes            | yes             |
| `SSH_JUMP_KEY`             | `SSH_JUMP_KEY`              | yes            | yes             |
| `SSH_JUMP2_HOST`           | `SSH_JUMP2_HOST`            | yes            | yes             |
| `SSH_JUMP2_KEY`            | `SSH_JUMP2_KEY`             | yes            | yes             |
| `ANSIBLE_JUMP2_HOSTS`      | `SSH_JUMP2_HOSTS`           | yes            | yes             |
| `ANSIBLE_CHECK_KEY`        | `SSH_CHECK_KEY`             | yes            | no              |
| `ANSIBLE_HOST_CHECK_KEYS`  | `SSH_HOST_CHECK_KEYS`       | yes            | no              |

`control-plane-step` (the owner's gated step) also takes `ANSIBLE_KNOWN_HOSTS` as
`SSH_KNOWN_HOSTS`, `SSH_JUMP_HOST` and `SSH_JUMP_KEY`, three secrets in all.

That is ten names in `ansible-plan` and the eight the apply job reads in `ansible-hosts`. The
apply keys, `SSH_APPLY_KEY` and `SSH_HOST_APPLY_KEYS`, are already secrets of `ansible-hosts`
and are not touched. `GEMINI_API_KEY` and any organisation secret are not in the map.

## The token

`COPY_SECRETS_TOKEN` is a fine-grained personal access token the owner creates for this
repository only, with a one-day expiry. Its minimum permissions, from GitHub's fine-grained
permission table for the endpoints used:

| Permission     | Level | Endpoint                                                        |
| -------------- | ----- | --------------------------------------------------------------- |
| Administration | write | create or update an environment, add a deployment branch policy |
| Environments   | write | read the public key, write and list environment secrets         |
| Actions        | read  | read an environment and its deployment branch policies          |
| Metadata       | read  | added by GitHub to every token                                  |

Contents, pull requests and every other permission stay at no access.

## Output

Every line goes through `Reporter`. It refuses, and aborts the run, rather than print a line
holding a secret value (or a line of a multi-line value) of eight characters or more. Nothing
is written to a file, an artifact, a cache, the step summary or a step output. An API error
prints the method, path and status, never the body. An unexpected error prints its type only.

Exit codes: 0 done, 1 a problem (a refused environment, an empty secret, an API error, a
missing name), 2 refused to run, 3 a value was about to be printed.

## Tests

`test_copy_secrets_to_environments.py` runs against an in-memory fake of the API:

- the map equals the plan (secret, target name, environments, per-environment counts: ten in
  `ansible-plan`, eight in `ansible-hosts`, three in `control-plane-step`);
- an empty or absent source, each of the ten in turn, refuses by name and makes no API call at
  all, in a live run and in a dry run; several empty ones are named once each, in order;
- every mapped name is written sealed; the sealed text is not the value; the real sealed box
  round trips when PyNaCl is installed;
- a dry run makes only GET calls, and only the word `false` turns writing on;
- a missing environment is created with `main` alone; an existing main-only one is never PUT;
  one with a policy that is set but not `main` alone, or with a tag policy named main, is
  refused, never PUT, and gets no secret;
- an environment with a null policy is restricted to `main`; the PUT carries its reviewers, wait
  timer and flags; a fake API that drops them anyway, leaves a stale policy or fails the PUT
  leaves the run red with no secret written; a dry run says `would restrict` and writes nothing;
- the run is refused off main, off dispatch, in another repository, without the token;
- sentinel values never reach the captured output of a live run, a dry run, a verify or a
  failing run, and the reporter refuses a line holding one;
- the workflow file: dispatch only, no token permissions, main-only job, SHA-pinned actions,
  exactly the mapped secrets and the token passed, the hashed install.

Sabotage of the empty-source refusal: with the check removed from `run_copy`, the cases above go
red (the run goes on and writes the other secrets); restored, they pass. Sabotage: with the reporter's check disabled the three reporter cases and the leak case go
red; with a value also logged on set, the live-run case goes red too; with an existing
environment rewritten, the refusal cases go red; with the reviewers left out of the restricting
PUT, four restricting cases go red. Restored, all pass.
