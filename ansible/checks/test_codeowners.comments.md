# Comment narrative for `test_codeowners.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-11)

```text
Tests that the owner's paths are the owner's in CODEOWNERS, and nothing else is.

This reads .github/CODEOWNERS the way GitHub does (the last matching line wins; the matcher is
codeowners_match.py). The owner reviews GitHub workflows, actions and scripts (a directory line
each, with the workflow lines beside them, unchanged by the trim; there is no /.github/ blanket, so
the Dependabot settings and every other file under .github have no owner), the trust roots (the
pull-signer allowlists and signer include, the image verifier and its trusted root), the values
sealed to a host's key (encrypted, so no reviewer can read what one holds), mail (all of /mail/,
with its mx1 playbook and variables), Hetzner DNS, the scan and standards exemptions, every
CLAUDE.md and .claude/, and the documents aimed at people (README, the licences, the launch page
copy). The Markdown under /mail/, hetzner/dns/, ansible/trust/ and .github/ is released again, so
owning those directories adds no gate to what merged on the reviewer App before. Everything else
merges on the reviewer App's approval and green CI. The standards template's lines are the file's
final lines (SYNC-1).
```

## Block 2 (source lines 217-222)

```text
Why a workflow or action file stays owned, read from its own text.

A file stays owned when it names a secret other than GITHUB_TOKEN, carries an environment,
grants any write permission, has no explicit permissions block, or declares secrets on
workflow_call.
```
