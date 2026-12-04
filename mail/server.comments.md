# Comment narrative for `server.ts`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-9)

```text
The mail delivery host, hand-provisioned and imported here without ever
having been created or recreated by this program. It is not on GCP because
GCP blocks outbound port 25 unconditionally, which makes a delivery host
impossible there. See RUNBOOK-import-mail-host.md for the import procedure
and its zero-diff check.
```
