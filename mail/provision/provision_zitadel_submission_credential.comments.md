# Comment narrative for `provision_zitadel_submission_credential.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-7)

```text
Provisions the sign-in service's (Zitadel's) submission credential: an
account `noreply@publicpress.co.uk` with no password of its own and one app
password that can authenticate and submit mail, and nothing else. It can send
as that one address and no other.
Mechanism, refusals and failure modes: provision_zitadel_submission_credential.md.
```

## Block 2 (source lines 78-82)

```text
Refused unless the exact-address rule applies to `address`. It does when
the expression's fallback is the shipped `true` and no branch names this
address: another account's branch (the collector's) is none of this
script's business, but a branch for this account, or a fallback of
`false`, would let it send as anyone.
```
