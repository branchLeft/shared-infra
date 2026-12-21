# Comment narrative for `ci_select.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-7)

```text
Choose the Ansible shards a CI run must execute.

The rules, and why each errs towards running more, are in ansible/checks/ci_select.md. This
program reads the event, the changed files and the repository tree, and prints the two job
outputs as ``name=value`` lines. It uses only the standard library, because discover installs
nothing.
```

## Block 2 (source lines 28-32)

```text
A path ending in "/" names everything under it; any other entry names one file.
What decides the verdict of every role: a change to any of these executes every shard.
The three checks files are named one by one, because the shards read them and the rest of
ansible/checks/ is lint-only. The order matters: needed_units tests EVERY_SHARD before
LINT_ONLY, so these three win over the folder entry in LINT_ONLY below.
```

## Block 3 (source lines 100-104)

```text
    Return the paths outside ansible/ that a unit's symlinks point at.

    A role ships a file or directory by linking to it, so the link's target is read
    whenever the role is applied.
```

## Block 4 (source lines 120-125)

```text
    Return ``line`` without its comment, if it has one.

    A ``#`` starts a comment only at the start of a line or after a space, and only outside a
    quoted string. A quote left open by an apostrophe in prose keeps the rest of the line
    quoted, so a comment missed that way is still scanned: the failure is a false positive.
```

## Block 5 (source lines 181-189)

```text
    Map each path outside ansible/ that a role or pattern reads to the units that read it.

    The answer is kept for the life of the process: one run reads the tree once.

    A unit reads a file either by its full path (found in molecule/ and tests/) or by its
    name inside a directory outside ansible/ that the unit names, such as the four
    reconciler sources the egress_nat verify reads from hetzner/provision. Those names
    are looked for in the unit's molecule/, tests/, vars/ and defaults/ text.
```

## Block 6 (source lines 266-270)

```text
    Return the lines under the key on ``lines[number]``, which sits at ``indent``.

    The block ends at the first line that is no deeper than the key. A list may sit level with
    its key, so with ``dashes`` a line at the key's depth that starts a list item stays in.
```

## Block 7 (source lines 317-325)

```text
    What a structured read of every role and pattern says about how they reach each other.

    The textual scan in ``text_references`` finds a neighbour that a file names. This one reads
    the Ansible keys that make one unit run another: ``include_role``, ``import_role``,
    ``roles:``, ``dependencies:``, ``import_playbook``, a handler that only another unit
    defines, and a symlink into another unit. A reference it cannot map to a unit goes in
    ``unresolved``, because a selection that cannot see every way a unit is reached must not
    narrow.
```

## Block 8 (source lines 440-444)

```text
        Return the units a path under ``playbook_dir`` can reach from a file in ``unit``.

        The playbook that includes a file may sit in the file's directory or in any directory
        above it up to the unit's root, so each is tried and every unit reached is returned.
```

## Block 9 (source lines 457-464)

```text
        Return the units the role name ``value`` names, or None when it cannot say.

        A name resolves when it is ``branchleft.U``, a bare ``U``, or a path ending in ``U``,
        where U is a role or pattern. A ``{{ variable }}`` is read through the unit's own
        definitions of it (every one must resolve); a ``{{ playbook_dir }}`` path is tried from
        the file's directory and each one above it; a name built with a trailing ``~ "/U"``
        names U. Anything else is left unresolved.
```

## Block 10 (source lines 507-512)

```text
        Read the one reference a line may hold, or record it as unresolved.

        A line that names ``include_role``, ``import_role`` or ``roles:`` in a form ``read_key``
        does not parse (a flow-style task, ``action: include_role``, a quoted key) cannot be
        mapped to a unit. It is unresolved, so every shard runs.
```

## Block 11 (source lines 651-655)

```text
    Return ``(path:line, text)`` of each role reference the structured scan cannot map.

    While this list is not empty, a change to a role or pattern runs every shard, because one
    of these may be a way the changed unit is reached that the selection cannot see.
```

## Block 12 (source lines 668-673)

```text
    Map each role or pattern to the other ones whose files name it.

    A unit names another by its collection name (``branchleft.name``), by a relative path
    (``../name``) or by its path from ansible/ (``roles/name``), in a file that is not a
    ``.md`` file. A README is prose and is not read. A unit's own tests/unit is not read
    either: the lint job runs every unit's suite on each change to Ansible (the units leg runs
    the roles' suites and typed_module's, and "Test the checks" runs the patterns' that have no
    other step, as ``test_pattern_unit_suites.py`` pins), so a name in one links nothing the
    job does not already run. A comment is cut first, except in a file with a triple-quoted
    string, which is read whole, since a line that opens with a hash inside such a string may
    hold a path. A comment kept by mistake runs one shard more, never one less.

    A name held only as a Python string literal, such as ``ROLES / "host_look" / "vars"``,
    names nothing here. See ci_select.md for what that can miss.
```

## Block 13 (source lines 690-695)

```text
    Map each role or pattern to the other ones that run when it changes.

    Every edge the textual scan finds, and every edge the structured scan finds (a role
    called by name, a play's ``roles:``, a handler another unit defines, a link into another
    unit). The union only ever adds edges to the textual scan, so a selection never narrows.
```

## Block 14 (source lines 703-707)

```text
    Return the roles and patterns whose Molecule scenario names a host's owner values file.

    A comment that names the file is no read, so the comments are removed first. A host
    with no such scenario selects no shard.
```

## Block 15 (source lines 727-731)

```text
    Return the roles and patterns (and the skeleton) the changed files call for.

    None means every shard: a file that decides what every role is held to, or a file under
    ansible/ that no rule here names.
```

## Block 16 (source lines 775-780)

```text
    Return the shards a run of ``event`` must execute, given the files it changed.

    ``changed`` is None when the run cannot say what changed. A pull request and a merge-queue
    entry are narrowed by their diff, by the same rules. Every other event (the weekly sweep, a
    manual run, one nobody planned for) runs every shard, whatever ``changed`` says.
```

## Block 17 (source lines 799-809)

```text
    Return the shards a pull request's own role and pattern files select, or None.

    None means the question does not arise: the event is not a pull request, the changed
    files are unknown, or none of them is a run-everything file. Otherwise this is the part
    of the choice the pull request itself asks for: the shards of the roles and patterns it
    changed, those that name them, and those that read a changed file outside ``ansible/``,
    found from the changed files with the run-everything ones left out. If those files cannot
    narrow the choice (an unrecognised file under ``ansible/``, a role reference the scan
    cannot map), the answer is every shard.
```

## Block 18 (source lines 839-843)

```text
    Return the changed files from a NUL-separated list, or None when it was not written.

    A missing file means the workflow could not diff (the base commit is unknown), so the
    caller runs everything.
```

## Block 19 (source lines 779-788)

```text
    Return the shards the gate's shard job runs for ``event``.

    On a pull request that changed a run-everything file this is ``direct_selection``: the
    shards of its own files, none when it has only run-everything files. Every other case is
    ``select``. ``select`` itself keeps answering every shard for a run-everything file,
    because the merge queue reads it: the queue tests everything when the harness or the lock
    changes, and must go on doing so.
```

## Block 20 (source lines 741-770)

```text
    Return the roles and patterns that read the carried-image list ``path``, or None.

    A role reads a list from ``{{ role_path }}/../../images/``, so the list is named by its file
    name alone. None (every shard) when the path is deeper than the folder, when no role or pattern
    names the file, or when a playbook names it: a playbook's reads are not mapped to a unit here.
```
