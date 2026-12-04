# Comment narrative for `check_zitadel_sender_scope.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-7)

```text
Proves the sign-in service credential's sender scope on the live server:
one SMTP session over STARTTLS, one sender it must accept, two it must refuse.
No message body is ever sent (the session stops after RCPT and resets), so the
check costs no sending reputation and delivers nothing.
Mechanism: provision_zitadel_submission_credential.md.
```
