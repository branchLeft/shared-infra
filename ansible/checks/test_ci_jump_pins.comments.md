# Comment narrative for `test_ci_jump_pins.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-17)

```text
Pins on the ci_jump role: its copies stay equal to their homes, the key file and the sshd
drop-in are made from one destination list, its output stays out of the plan scan and free of the
jump account's name, and the order and hiding of its tasks stay as they are.

The role writes the key options and the sshd Match block of the account the gated run jumps
through, so a drift here is a silent widening, a key that can open a port on the jump host, or a
plan that is withheld. Each pin is shown red on a sabotaged copy of the files it reads, and green
again once the file is put back.

The plan scan. The gated apply withholds a host's whole plan when one line reads like a credential
assignment (branchLeft/github-workflows, .github/actions/ssh-check-hosts/action.yml, the
credential-assignment row of `patterns`, line 434 at tag v1.0.19, applied with grep -Ei). The role's
module carries a copy of that pattern as SCAN_PATTERN and this test holds the role's text to it.
Drift of the copy from the original is NOT checked here: no test holds the original and the copies
equal yet, and when one exists this copy is replaced by an import of its constant. Until then a
change of the original is not seen by this file.
```

## Block 2 (source lines 77-81)

```text
Import the role's module from the tree under root, as a new module each time.

Raises:
ImportError: when the file cannot be loaded as a module.
```

## Block 3 (source lines 300-306)

```text
No path the role writes or the module pins is made from the account's name, and the paths
of the earlier hand-made layout, which are, are the only ones that are.

The name is held out of this public repository and of every public log, and a path is printed
by a lot of tooling (a stat, a diff, a plan line), so a path made from it is a leak whatever
hides the task. Each managed path is rendered with a realistic name and must not hold it.
```

## Block 4 (source lines 506-511)

```text
The findings for a host whose file turns the role on: an address, destinations and keys.

What an address, a destination or a key may look like is the role's rule alone, in its
module; this holds only that none is missing or of the wrong shape, so a half-filled file
cannot pass for an enabled host.
```

## Block 5 (source lines 536-540)

```text
The spec, the defaults and every owner's file name the same variables.

The defaults ship inert. A host's file ships the defaults too, unless it turns the role on
(the flag true), and then it must bring an address, destinations and keys.
```

## Block 6 (source lines 765-772)

```text
Is this a task that asks whether an account's name is set and handles nothing of it?

The name may be absent from the host's file (it is the one optional input), so the role asks
whether it is set and says so. Such a task is an assert or a debug whose only mention of the
name is the exact test ``ci_jump_user is [not] defined`` and the key's name in a literal
message. A message that is templated, or any other use of the name, is a handler of it and
stays under the no_log rule.
```

## Block 7 (source lines 871-875)

```text
The account's name is in the module's arguments: any task that names the variable must
hide its result. The drop-in that holds it is written by a hidden task (checked below).
The paths of the earlier hand-made layout are made from the name, so a task that names one
handles the name as much as one that names the variable: it hides its result, and a task
that can show a diff hides that too.
```
