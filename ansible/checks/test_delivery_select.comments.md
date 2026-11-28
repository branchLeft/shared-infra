# Comment narrative for `test_delivery_select.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-12)

```text
Tests for the choice of Molecule shards of a delivery run (delivery_select.py).

A shard wrongly left out is a role that reaches a host without its container test, so these
tests are written from that side. They show, on the real tree, that a role or pattern change
selects that role and that a document change selects nothing; that the base of the diff is the
last delivery that finished green and not the commit before the push (a delivery that the next
push cancelled has tested nothing); and that every failure, in the program or in the shell step
that runs it, ends in every role and pattern and never in none.

Each control is also shown able to fail: the sabotage tests break the selection or the base and
require the guard to go red, so a guard that has gone blind fails here.
```

## Block 2 (source lines 123-127)

```text
Stand in for GitHub when it cannot be reached.

Raises:
SelectionError: always.
```

## Block 3 (source lines 229-233)

```text
The guard: a role change must select that role.

Raises:
AssertionError: the role change selected nothing.
```
