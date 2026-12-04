# Comment narrative for `run_harness.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 72-79)

```text
A scenario may leave out some of the Molecule steps, so that a role whose steps do
not fit one shard's time limit can share them out between its scenarios. The file
is skip-steps.txt, beside the scenario's molecule.yml: one step name per line, and a
line that starts with # is a comment. It is not YAML, because ansible-lint takes any
YAML file in a scenario directory for a playbook. A scenario with no such file runs
every step. Only these steps may be left out: create, prepare, converge and destroy
are what any run needs, and a step that no scenario of the role runs would be a check
that never happens, so that is refused.
```

## Block 2 (source lines 238-246)

```text
Name each platform that asks for privilege with no comment above any of its own keys.

    Each entry is the platform name and the keys it asks with, for the refusal to name.

    Each platform is judged by the lines of its own privilege keys, read from the
    round-trip parse of ``text``. A comment above one platform's key never explains
    another platform, so one platform with two commented keys cannot cover a second,
    bare one. A platform whose key positions cannot be read is counted as unexplained.
```

## Block 3 (source lines 304-309)

```text
Return the steps a scenario leaves out, and what is wrong with the file that says so.

    The file is ``skip-steps.txt`` in the scenario's directory. No file leaves nothing
    out. A file with a problem leaves nothing out either, and the problem is returned
    for ``scenario-limits`` to fail on.
```

## Block 4 (source lines 345-351)

```text
Return every way the role's Molecule scenarios break the limits of ANS-15.

    Every scenario file of the role is read, whichever one this run executes. The
    default scenario and the one being run must exist: a shard for a scenario that
    is not there fails here and is not skipped. The step lists are read the same way
    (``skip_problems``).
```

## Block 5 (source lines 403-417)

```text
Return the Molecule steps for one scenario of a role, in the order they run.

    Every command names the scenario with ``-s``: Molecule runs ``default`` when it is
    not told, so a second scenario that was not named would never run and its shard
    would pass on the first. ``check-fresh`` precedes any real converge;
    ``molecule-check`` is Molecule's own action; ``destroy`` names the scenario too.
    A step the scenario's ``skip-steps.txt`` leaves out stays in the list, marked skipped,
    so the summary shows it as SKIP and not as missing.

    Given ``base_config`` (a file holding ``CHECK_ONLY_CONFIG``), ``molecule-check`` runs
    only Molecule's check action on the instance already configured, instead of
    Molecule's default sequence that destroys, recreates and converges it first. That
    pass is then counted like ``check-configured``, and it must print a PLAY RECAP, so
    a narrowing that ran nothing cannot pass. Without it, the full default sequence runs.
```

## Block 6 (source lines 483-489)

```text
Print a step's output and return its status.

    A no_changes step fails on a change. A needs_recap step fails when its output has no
    PLAY RECAP line, because a run that played nothing has also changed nothing.
    The group header names the step's elapsed seconds when they are given, so a slow
    step shows in the log beside its status.
```

## Block 7 (source lines 541-546)

```text
Run every step for one scenario of a role.

    ``reasons`` receives why each failed check failed. The static checks read the whole
    role and run in every scenario's run; the Molecule steps run the one scenario.
    ``base_config`` narrows ``molecule-check`` (see ``molecule_steps``).
```

## Block 8 (source lines 90-95)

```text
Molecule's own `check` action rebuilds the instance and converges it for real
before its one check-mode pass (its default check_sequence is dependency,
cleanup, destroy, create, prepare, converge, check, cleanup, destroy). The
harness has already built, converged and checked the instance by then, so it
hands Molecule this base configuration, which narrows the sequence to the
check action alone: the one pass that ANS-15 requires, with no second build.
```
