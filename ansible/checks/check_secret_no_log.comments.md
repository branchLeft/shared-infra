# Comment narrative for `check_secret_no_log.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-14)

```text
Check that a secret reaches no task without no_log, and that the secret names agree.

R1 takes each secret option of a role (an argument with no_log: true) and follows it through
the role's vars/ and defaults/ to every variable whose value names it. A task under tasks/ or
handlers/ that names one of those variables must set no_log: true, and a task that writes a
file from one must set diff: false. R2 holds the host_inputs loader's rows to the options they
feed. R3 holds the secret table of the pattern README to the options and their sources, and the
older table of script-side names to the files that read them. R4 refuses a task of a role that
holds a secret that the check cannot follow. What a task calls, and which file an include names,
is decided by Ansible's own task parser and plugin loaders (see "The task layer" below), never by
a spelling matcher of this module. The rules, and what they do not see, are in
ansible/checks/check_secret_no_log.md. A finding names the rule, the file and the
task, never a value.
```

## Block 2 (source lines 249-253)

```text
    The names a parse tree loads. A name bound by a loop is counted too, which can only ask
    for more no_log. A name in `partial` holds a secret only in some attributes, so it counts
    unless it is read through a declared non-secret attribute (x.slug, x['slug']), counted
    (length, count), or mapped to a declared non-secret attribute. Anything else counts,
    including a call on it: only the read of the name by itself is looked at, never what follows.
```

## Block 3 (source lines 446-453)

```text
    What a task calls, as Ansible's own parser and plugin loaders resolve it. `kind` is "tasks"
    for an include_tasks or import_tasks, "role" for an include_role or import_role, and "module"
    for every other action. `action` is the name as the parser returns it, `fqcn` the name the
    plugin loader resolves a module to, `args` the arguments after Ansible has merged the task's
    `args:` keyword and the free-form text. For an include of tasks, `target` is the file Ansible
    itself chooses (TaskInclude.check_options) and `apply_vars` what the include binds under
    `apply: vars:`. `problem` says why the task cannot be followed (the parser refuses it, or the
    action does not resolve), and is None when the task resolves.
```

## Block 4 (source lines 485-489)

```text
    Add the role's own `library/` and plugin directories to Ansible's loaders, as Ansible does
    when it loads a role (Role._load_role_data calls add_all_plugin_dirs). A module the role
    ships then resolves, as it does in a play. The directories stay added for the process, as
    they do for a play, so a module of one role resolves for another role checked after it.
    Returns the names of the files the role ships there, which a resolution may depend on.
```

## Block 5 (source lines 787-796)

```text
    Each variable of the role that holds a secret, mapped to the secret options it came from,
    and the subset of those that hold a secret only in some attributes, mapped to the attributes.
    A seed maps to itself, and an attribute seed to `name.attribute`. Taint follows a value that
    names a tainted variable, to a fixed point, and a variable reached through two secrets names
    both. It follows a loop over a tainted variable into the loop variable the loop names, role
    wide, because an included task file reads that variable: a loop over the attribute seed
    alone gives a loop variable with the same secret attributes. A name bound by a task's
    `vars:` (an include's too) is followed the same way, role wide, because the included file
    reads it and no_log on an include does not reach the tasks it includes. An include that
    passes such a name into a file the check cannot read is a finding.
```

## Block 6 (source lines 923-927)

```text
    The variables a task names in any position that prints or uses a value. The expression
    keywords are left out: they print only their expression, and the refusal asserts are read
    for their coded messages. A secret named in an assert's fail message still counts. An assert
    is what Ansible resolves to the assert action, whatever its spelling, and its `that` is read
    from the arguments Ansible's parser merged, wherever the task wrote them.
```
