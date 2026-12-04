# Comment narrative for `provision_diagnostic_credential.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-7)

```text
Provisions the read-only diagnostic API key for Stalwart on mx1; mechanism, the two fences and the failure modes are in provision_diagnostic_credential.md.
Usage (on mx1, as root; every run reads before it writes):
    python3 provision_diagnostic_credential.py --dry-run   # reads only, prints the plan
    python3 provision_diagnostic_credential.py             # creates what is missing, then proves the scope
    python3 provision_diagnostic_credential.py --revoke    # destroys the key and its local record
```
