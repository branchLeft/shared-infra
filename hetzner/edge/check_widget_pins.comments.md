# Comment narrative for `check_widget_pins.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-16)

```text
Fail when the edge image's /bl-assets/ widget files drift from ghost-platform's pins.

The edge Dockerfile names one commit of branchLeft/ghost-platform
(WIDGET_SOURCE_COMMIT), seven ADD lines carrying sha256 sums, and that commit's
widgets/pins.json carries one row per file with a sha384 digest and a byte
count. This check fetches the same bytes the image build fetches, from that
commit, and fails unless all of these agree:

- the ADD file names are exactly the file names the pins' servedPath values name;
- each ADD sha256 equals the sha256 of the fetched bytes;
- each pins row's sha384 and bytes equal the fetched bytes.

Run from CI with no arguments. The tests in test_check_widget_pins.py use the
same functions with fetched bytes supplied in memory.
```
