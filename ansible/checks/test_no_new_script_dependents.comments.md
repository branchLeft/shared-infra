# Comment narrative for `test_no_new_script_dependents.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-9)

```text
A pending-role script is listed in ``hand_installers.yml`` and is due for removal in favour of an
Ansible role (the script-removal programme). A tracked file depends on a script when its text names
the script's repo-relative path or its basename, and a shared basename counts for every script that
carries it. ``hand_installers_dependents.yml`` maps each dependent file to the sorted list of
pending-role scripts it names. The test fails on a new dependency, on a file that names one with no
row, on a row naming a script the file no longer names, and on a row for a file that is gone. The
baseline only shrinks. To change it, edit it by hand in the same change; nothing regenerates it.
```
