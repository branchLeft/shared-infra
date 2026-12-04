# Comment narrative for `provision_sending_domain.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Reconciles a sending domain on Stalwart: the domain object and its one
DKIM signing key, then prints the DNS records that key needs published.

    python3 provision_sending_domain.py <domain> [--selector bl] [--dkim-only] [--json]

Narrative, usage notes and rationale: see `provision_sending_domain.md` next to this file.
```
