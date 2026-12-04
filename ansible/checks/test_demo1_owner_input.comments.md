# Comment narrative for `test_demo1_owner_input.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-8)

```text
demo1 receives the owner's due-diligence address from its host inputs file.

The address is never in this repository. demo1 takes it the way the other hosts take their
private values: a row of the host_inputs loader, listed as optional (so the pull is not stopped
before the owner places the value), and the loader applied in demo1's playbook before any role
that reads the value. The loader's own refusals (an empty or blank value) are held by its
registry test; the broker's refusal of an absent value is held by the broker_deploy unit tests.
```

## Block 2 (source lines 25-29)

```text
Return a YAML mapping as a dict, or fail the test when it is not one.

Raises:
TypeError: the value is not a mapping.
```

## Block 3 (source lines 37-41)

```text
Return a host-to-names mapping of the loader, with each name list as strings.

Raises:
TypeError: a host's value is not a list.
```

## Block 4 (source lines 56-60)

```text
Return the roles of a host playbook's one play.

Raises:
TypeError: the playbook holds no play.
```
