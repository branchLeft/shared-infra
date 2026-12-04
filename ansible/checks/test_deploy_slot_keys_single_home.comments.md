# Comment narrative for `test_deploy_slot_keys_single_home.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-8)

```text
Check that the slot provisioning program has one home and that the role's pins match it.

The program is `hetzner/provision/provision_deploy_slot.py`. The deploy_slot_keys role installs it
from there and holds no copy and no link of it. Its module pins, for itself, every path, mode and
word the program writes into the deploy account's authorized_keys, and refuses a program whose
constants differ. This file holds those pins to the program and to the wrapper that deploy_tooling
installs, so a change to one of the three without the others fails here, in CI, and not on a host.
```

## Block 2 (source lines 34-38)

```text
Return the module's pinned values and which program constant each one is checked against.

The first mapping is every top-level ``PINNED_*`` literal by name. The second is the module's
``PINNED_PROGRAM_CONSTANTS``: the program constant's name to the name of the pin it must equal.
```

## Block 3 (source lines 68-72)

```text
Import the slot program from its file, without putting its directory on the path.

Raises:
ImportError: the file cannot be loaded as a module.
```

## Block 4 (source lines 92-96)

```text
Return every path under the role that is a copy of, or a link to, the program.

A file with the program's name, a file with the program's bytes under any name, and any
symbolic link at all (a link under the role is a second path to some other file) are copies.
```
