# Comment narrative for `test_registry_key_callers.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-19)

```text
A private image needs the host's read key, which docker finds through DOCKER_CONFIG. The directory
is one constant, `deploy_verifier_registry_docker_dir` in the deploy_verifier role's vars. A role
may not import another role (ANS-12), and deploy_verifier is applied after some of the roles that
pull on a host and is not in a role's Molecule scenario, so each caller keeps a pinned copy in its
own vars (the way the ci_login copies are kept) and this test holds the copies to the constant:

  * the callers are found by scanning the role and pattern tasks, not named by hand. A caller is
    a task that runs `docker pull`, `docker run`, `docker create`, `docker compose` with
    `up`, `run`, `pull` or `create`, a community.docker module that pulls or starts, or a script
    from the role's files that does one of those;
  * each caller sets `DOCKER_CONFIG` in its `environment` (its own, or its block's) to
    `{{ <role>_registry_docker_config }}`, never to a literal;
  * that variable sits in the role's vars, where no inventory can move it, and equals the constant;
  * no task file holds the path as a literal;
  * every program under hetzner/provision that pulls or runs an image names DOCKER_CONFIG.

Each rule is shown red on a synthetic tree with the fault in it and green once it is put right.
```

## Block 2 (source lines 202-204)

```text
A program from a release, or a unit the role installs, pulls and runs them where no task of
the role does, so the role must hand it the directory itself: in a unit drop-in it templates,
or in the Environment line of the static unit it installs.
```
