# copy_secrets_to_environments.py

A one-off. It copies this repository's Actions secrets into the main-only environments that
replace them, so the owner does not paste each value by hand. GitHub never returns a secret's
value and has no copy call, so the only copier is a run that reads each value as
`${{ secrets.NAME }}` and writes it back under the environment. The workflow
`copy-secrets-to-environments.yml` runs it. The removal pull request deletes both, this
file, the test, the requirements file, the CI workflow that tests them and the CODEOWNERS line the workflow needs.

## What it does

1. Refuses to run unless the event is `workflow_dispatch`, the ref is `refs/heads/main` and
   the repository is the expected one. The workflow's job has the same `if`.
2. For each environment in the map, reads it. If it is missing, it is created with a custom
   deployment branch policy and the one policy `main` (branch), then read back.
3. An environment that already exists is never changed: the script makes no PUT on it, so its
   required reviewers and other rules stay. It is refused, and no secret is written to it,
   unless it already allows `main` alone.
4. For each mapped secret, reads the value from the run's environment, fetches the
   environment's public key, seals the value as a libsodium sealed box and PUTs it under its
   target name. A secret empty in the run is skipped, named, and the run ends red.
5. `--verify` (the workflow's last step) lists each environment's secret names and fails if a
   mapped name is missing.

With `DRY_RUN` anything but `false` (the workflow's `dry_run` input, default true) it only
reads, and prints what it would create and set.

The map is `PLACEMENTS` at the top of the script: source name, target name, environments.
Six ansible secrets are written under the reusable workflows' input names (`ANSIBLE_HOSTS` to
`SSH_HOSTS`, `ANSIBLE_KNOWN_HOSTS` to `SSH_KNOWN_HOSTS`, `ANSIBLE_PUSH_HOSTS` to
`SSH_PUSH_HOSTS`, `ANSIBLE_JUMP2_HOSTS` to `SSH_JUMP2_HOSTS`, `ANSIBLE_CHECK_KEY` to
`SSH_CHECK_KEY`, `ANSIBLE_HOST_CHECK_KEYS` to `SSH_HOST_CHECK_KEYS`). `SSH_APPLY_KEY`,
`SSH_HOST_APPLY_KEYS`, the secrets already in environments, and any organisation secret are
not in it. The environment `production` has a required reviewer and no branch policy today:
the script refuses it until the owner has added `main` in the web UI, because a PUT could
drop its reviewers.

## The token

`COPY_SECRETS_TOKEN` is a fine-grained personal access token the owner creates for this
repository only, with a one-day expiry. Its minimum permissions, from GitHub's fine-grained
permission table for the endpoints used:

| Permission     | Level | Endpoint                                                |
| -------------- | ----- | ------------------------------------------------------- |
| Administration | write | create an environment, add a deployment branch policy   |
| Environments   | write | read the public key, write and list environment secrets |
| Actions        | read  | read an environment and its deployment branch policies  |
| Metadata       | read  | added by GitHub to every token                          |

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

- the map equals the plan (secret, target name, environments, per-environment counts);
- every mapped name is written sealed; the sealed text is not the value; the real sealed box
  round trips when PyNaCl is installed;
- a dry run makes only GET calls, and only the word `false` turns writing on;
- a missing environment is created with `main` alone; an existing one is never PUT; an
  environment without a main-only policy, or with a tag policy named main, is refused and gets no secret;
- the run is refused off main, off dispatch, in another repository, without the token;
- sentinel values never reach the captured output of a live run, a dry run, a verify or a
  failing run, and the reporter refuses a line holding one;
- the workflow file: dispatch only, no token permissions, main-only job, SHA-pinned actions,
  exactly the mapped secrets and the token passed, the hashed install.

Sabotage: with the reporter's check disabled the three reporter cases and the leak case go
red; with a value also logged on set, the live-run case goes red too; with an existing
environment rewritten, the refusal cases go red. Restored, all pass.
