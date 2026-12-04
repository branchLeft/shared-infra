# Comment narrative for `test_ci_python_steps.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Tests that the Python under ansible/ is checked by the Ansible workflow.

A program a new host runs as root, and the tool that builds its first-boot record, are
code like any other: mypy, ruff and their unit tests must run on them in CI. These tests
read .github/workflows/ansible.yml and fail when a directory of such Python is not named
there, so adding one without wiring it is red rather than silently unchecked.
```

## Block 2 (source lines 30-34)

```text
Return the pattern the workflow's role program step greps each pyproject.toml for.

Raises:
AssertionError: The workflow has no such step.
```

## Block 3 (source lines 43-48)

```text
Return the roles with a Python file directly in files/: the code a host runs as root.

Fixtures under molecule/ are not a role's program and are not counted. A link in files/ is
not the role's own program: the file it reaches is held, and checked, by the role that
owns it.
```

## Block 4 (source lines 60-65)

```text
Return whether the library step also type-checks, lints and format-checks files/.

A role with a library/ is visited by that step and skipped by the role program step, so a
program in the files/ of such a role is checked only if the library step names files/ in
all three commands. The step is read from its name to the next step.
```

## Block 5 (source lines 82-89)

```text
Return the roles that ship a program and that the workflow's steps do not check.

The role program step visits a role only when it has tests/unit/, and skips it when it has
a library/ or when its pyproject.toml has no line that matches the selector. A role with a
library/ is visited by the library step instead, which checks its files/ too when
``library_step_covers_files`` is true. Each other case is a way for a program to get no
mypy, ruff or unit tests in silence.
```

## Block 6 (source lines 145-149)

```text
Return every line that installs or downloads the lock, with or without the hash flag.

A backslash continuation is joined to the line it continues first, so a command split over
two lines is matched whole, as the shell reads it.
```

## Block 7 (source lines 155-160)

```text
Return the lock installs that do not refuse a source build.

--require-hashes alone does not cover everything pip runs: an entry with no wheel for
the interpreter is built from its source archive, and the build backend it asks for is
fetched from the index with no hash. --only-binary=:all: removes the build.
```

## Block 8 (source lines 165-171)

```text
Return the lock installs and downloads not immediately preceded by the same one for the pin.

The pinned pip must be installed before the lock, in the same environment and in the same
way, so its twin is the lock line with the file swapped: the same pip, the same hash and
wheels-only flags, the same offline options. A lock line with another line before it, or
none, is returned.
```

## Block 9 (source lines 206-210)

```text
Return every README* file under ansible/ except the one that holds the install recipe.

The skeleton's README.md.j2 is included: every new role's README is made from it. So is each
markdown file beside a check in checks/, where a check's narrative lives.
```
