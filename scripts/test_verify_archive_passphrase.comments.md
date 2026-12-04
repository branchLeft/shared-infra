# Comment narrative for `test_verify_archive_passphrase.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-21)

```text
Unit tests for verify-archive-passphrase.

The claim this script makes is "the escrowed passphrase still opens this
archive", and it is checked immediately before an irreversible key
destruction. The failure that matters is therefore a **false PASS** -- a run
that reports success without having decrypted anything, or one that decrypted
against a passphrase the operator did not supply. Most of what follows is
aimed at that shape rather than at the happy path.

The second failure that matters is a decrypted value reaching a terminal.
Pulumi emits one on exactly one path -- a correct passphrase over a corrupt
archive, where the JSON parse error quotes a character of the plaintext -- so
there is a test that this script's own output never carries what Pulumi wrote.

`pulumi` itself is stubbed everywhere below. These tests therefore prove the
orchestration, the classification and the environment handling; they do not
prove that `pulumi stack init` validates a salt or that `pulumi stack import`
decrypts, which are properties of Pulumi observed by running it and recorded
in the runbook section this script belongs to.
```

## Block 2 (source lines 100-105)

```text
Stands in for the `pulumi` binary.

`whoami` answers with whatever backend the environment selected, so a test
can make Pulumi report a *different* backend and prove the script refuses
to continue -- the guard that keeps this off live state.
```

## Block 3 (source lines 481-485)

```text
`main` end to end with `pulumi` stubbed.

`--pulumi` is pointed at this interpreter so the binary check passes; the
stub means it is never executed.
```
