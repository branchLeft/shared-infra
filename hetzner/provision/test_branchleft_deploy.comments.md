# Comment narrative for `test_branchleft_deploy.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-7, module docstring body)

```text
This script is the entire privilege of the CI deploy account, so its input
validation and its rollback path are security-relevant rather than
convenience behaviour, and both are covered here rather than left to a live
deploy to discover.
```

## Block 2 (source lines 55-64, FakeRun class docstring; summary line 54 was shortened in place)

```text
canned responses.

Each queued response is either a bare int (an exit code, empty stdout --
what every call except the discriminator check needs), a `(code, stdout)`
pair for a call that reads its output rather than only its exit code (the
discriminator check reads two: the `docker ps` container ids, then the
`docker inspect` state line), or a `(code, stdout, stderr)` triple for the
verifier, whose refusal is named on stderr.

Every call's keyword arguments are recorded in `kwargs`, so a test can pin
the environment and stdin a subprocess was started with.
```

## Block 3 (source lines 274-279, DeployLockTests docstring body)

```text
A second `flock` attempt against a *different* open file description on
the same path genuinely contends, even from within a single test process
-- the lock is attached to the open file description, not to the process
or to the file's bytes, so opening the lock path a second time here and
holding it is a faithful stand-in for a second `branchleft-deploy`
invocation, with no subprocess needed.
```

## Block 4 (source lines 1634-1638, ResolvesImageFromEnvTests docstring body)

```text
It decides two things at once: whether `deploy` will write a pin at all, and
whether `test_compose_unit_contract` demands the drop-in reset that drops the
pin. A misclassification therefore does not merely mis-report -- it either
exempts a stack from the guard or instructs its author to disable the pin.
Its input classes are covered directly rather than through `deploy()`.
```
