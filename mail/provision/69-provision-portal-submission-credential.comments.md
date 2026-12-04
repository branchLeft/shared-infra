# Comment narrative for `69-provision-portal-submission-credential.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-8)

```text
Mint the tenant portal's Professional enquiry submission credential (send-as sales@).

The same provisioner as 60 and 62, run with the portal's own send-as account, credential label
and description. The logic and its idempotence live in provision_website_submission_credential.py;
this file only sets the three values that differ. The mail_reconcilers role runs it as the
"portal" row of its mint table, so it is placed beside the provisioner in /root/mail-provision.
```
