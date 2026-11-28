# Comment narrative for `test_mail_collector_paths_agree.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-15)

```text
The mail collector's role and its input check name the same two paths, and run in one order.

mail_collector installs the unit that reads the owner's credentials file and the descriptor
directory. mail_collector_inputs reads the same two paths to refuse a file that is wrong before the
collector can start on it. The two roles are written separately and a role may not load another
(ANS-12), so each keeps its own copy of the paths and this test holds both to one literal. A rename
in either role alone would pass that role's own tests and leave the check reading a file the unit
never uses, so the check would pass on a file that does not matter and the unit would start on one
that was never checked.

The two roles land in separate changes, so the test reads whichever of them is in the tree and
requires at least one, and checks the two together when both are. The order check applies to the
playbook only when both are applied: the input check goes first, so a refusal stops the play before
the collector's role writes a descriptor or starts the unit.
```
