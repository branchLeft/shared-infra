# Comment narrative for `test_support_access_textfile_dir_agrees.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-12)

```text
The support-access textfile directory is the same in the three places that name it.

The break-glass textfile writer replaces `support_access.prom` in one directory, made by
`breakglass_grant_host`. The node_exporter unit names that directory with a second
`--collector.textfile.directory` flag, and the `node_exporter` role makes it too. A role imports
no role (ANS-12), so the three copies are held together here: a directory renamed in one place
alone leaves the exporter reading a directory the writer never writes, and the portal reads
every tenant's support access as unknown while every check stays green.

The writer's own copy (`OUTPUT_DIR` in branchLeft/ghost-platform) is not in this repository. The
role's Molecule scenario runs the pinned writer and reads the file where this directory says.
```
