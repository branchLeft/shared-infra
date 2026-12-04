# Comment narrative for `test_run_all.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
The base run sequence finds its children through its own directory, so each test copies it
into a temp directory beside logging fakes for the scripts it calls. Nothing
here touches a host: the real child scripts never run, and no command is read
from PATH beyond what bash itself needs.
```
