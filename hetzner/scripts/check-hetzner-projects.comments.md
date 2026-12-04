# Comment narrative for `check-hetzner-projects.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 31-47)

```text
--------------------------------------------------------------------------
Parsing

A real YAML parser is not available: this runs on a bare `python3` with no
site-packages, the same constraint the other scripts in this repo work under.

The repository's other YAML readers are of the same shape, for the
same reason. They are **not** shared and have diverged on purpose: that one
reads Pulumi-generated `Pulumi.<stack>.yaml` files, this one reads hand-written
`Pulumi.yaml` files and therefore has to cope with trailing comments,
duplicate keys and inline flow mappings that a machine-written file never
contains. Changing one does not imply changing the other, but a bug found in
either is worth looking for in the other.

Both are readers for their own files, not YAML parsers, and both say so
rather than pretending otherwise.
--------------------------------------------------------------------------
```
