# Comment narrative for `runbook_sections.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-6, module docstring body)

```text
A test that needs one section of a runbook must not define the section by the
text of a neighbouring one. Splitting on the next section's heading means that
renumbering or rewording the neighbour moves the slice, and the failure then
names something the edit never touched.
```
