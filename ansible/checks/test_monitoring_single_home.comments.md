# Comment narrative for `test_monitoring_single_home.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-6)

```text
Only monitoring_stack delivers the sixteen files and restarts the unit. These tests
read the roles' code and fail when another role names one of the files or the unit.
The sixteen are read from monitoring_stack's vars. The reasoning is in
ansible/roles/monitoring_stack/README.md, "Restart".
```
