# Comment narrative for `trigger_acme_renewal.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-9)

```text
Manually triggers an AcmeRenewal task for the mail domain -- not part of
the base run sequence, since Stalwart schedules its own renewals automatically once a
certificate has been issued (see mail/RUNBOOK-mx1-provision.md's "What
remains owner-gated" section). Use this only for testing, or if a
scheduling problem is suspected.

Looks up the domain id live rather than assuming it (registry ids are not
guaranteed stable across a rebuild). Usage:
```
