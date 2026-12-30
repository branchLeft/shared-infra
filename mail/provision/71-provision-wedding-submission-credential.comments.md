# Comment narrative for `71-provision-wedding-submission-credential.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-5)

```text
Mint the wedding site's submission credential (send-as info@ on its own domain).

The same provisioner as 60, 62 and 69, run with the wedding site's own domain, send-as account,
credential label and description. The logic and its idempotence live in
provision_website_submission_credential.py; this file only sets the four values that differ. The
mail_reconcilers role runs it as the "wedding" row of its mint table.

The domain and the mailbox come first, in this order, on the mail host:
provision_sending_domain.py robertandadele2026.co.uk (which prints the DNS records), then
provision_mailboxes.py --domain robertandadele2026.co.uk --only info. The mailbox forwards a copy
to rob@, as every mailbox outside the main domain does.
```
