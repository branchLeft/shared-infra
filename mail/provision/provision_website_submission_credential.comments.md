# Comment narrative for `provision_website_submission_credential.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-17)

```text
Provisions a dedicated, submission-only SMTP credential attached to an
existing mailbox account -- one that can send as that account's address but
cannot read its mailbox, or any mailbox, via IMAP. So a leaked app
credential (a website env var, a Ghost config value, ...) can never expose
real mail. Parameterised via SEND_AS_LOCAL / CREDENTIAL_LABEL /
APP_PASSWORD_DESCRIPTION (environment variables, defaults below) so the same
logic provisions every submission-only credential this platform needs --
currently the website contact form (send-as info@,
wired up by the website step 60), the blog's
transactional mail (send-as blog@, wired up by
the blog step 61), the Mailgun shim (send-as blog@,
the shim step 62) and Alertmanager (send-as alerts@,
the alerting step 64).

Narrative, usage notes and rationale: see `provision_website_submission_credential.md` next to this file.
```

## Block 2 (source lines 75-81)

```text
Pure diff. Returns one of:
"create"   -- no app password with our description exists yet
"orphaned" -- one exists remotely but nothing is recorded locally --
              the credential-loss scenario this script can detect but
              not fix (the plaintext is gone; see the module docstring)
"none"     -- already provisioned and already recorded, no-op
```
