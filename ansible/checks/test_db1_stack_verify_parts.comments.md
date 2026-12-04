# Comment narrative for `test_db1_stack_verify_parts.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-13)

```text
Unit tests for how the db1_stack verify cases are shared out between the scenarios.

Every case of verify.yml runs in the scenario whose name is its part, and a scenario that
names a part nobody runs would pass with its cases silently absent. assert_parts.yml
catches a listed part with no scenario; these tests catch the other way round, which it
cannot see: a scenario directory that is not listed, a listed part that no `when` names
(its cases would never run), and a `when` naming a part that is not listed (its cases
would never run either, and the name is a typo).

Sabotage, the CI-runnable red and then green for this dispatch: delete the
`verify_part == 'refusals_compose'` include from verify.yml, or the part from
verify_parts, and these tests fail; put it back and they pass.
```

## Block 2 (source lines 31-35)

```text
Return the names in verify_parts, in verify.yml.

Raises:
VerifyPartsError: verify.yml has no verify_parts list.
```
