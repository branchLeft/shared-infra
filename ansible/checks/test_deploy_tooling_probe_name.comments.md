# Comment narrative for `test_deploy_tooling_probe_name.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-8)

```text
Check that this role's Molecule fixtures name no instance the deploy wrapper would accept.

The compose unit contract test reads the repository for instance names and requires each to
be a registered stack. The role's probe instance is not one, and a register entry for it would
be an exemption. Its name is one the wrapper refuses, which that scan applies too, so it is not
read. This check fails when a fixture under this role's `molecule/` names an instance that the
wrapper's own rule accepts. Other roles' fixtures name real stacks, which the register covers.
```

## Block 2 (source lines 27-35)

```text
Return every written shape that names one instance, with a name class that is wide.

The shapes are the contract scan's own, built by its function from the class given here, so
that a shape added to that scan is read here too and this check holds no list of its own.

Raises:
    RuntimeError: the contract scan cannot be loaded as a module.
    TypeError: its shapes are not a tuple of compiled patterns.
```

## Block 3 (source lines 56-61)

```text
Return the stack-name rule the deploy wrapper applies, read from the wrapper itself.

Raises:
    RuntimeError: the wrapper cannot be loaded as a module.
    TypeError: the wrapper's rule is not a compiled pattern.
```
