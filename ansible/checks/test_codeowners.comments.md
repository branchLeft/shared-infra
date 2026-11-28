# Comment narrative for `test_codeowners.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-11)

```text
Tests that the guardrail files and the human-facing documents are the owner's in CODEOWNERS.

This reads .github/CODEOWNERS the way GitHub does (the last matching line wins; the matcher is
codeowners_match.py). The owner reviews only guardrails (this file and its proof, the workflows and
the gates they run, the apply-gate allowlists, the guard tests, the floors, CLAUDE.md, .claude/) and
documents aimed at people (README, licences, the launch page copy). Everything else, the edge,
firewall, mail host, Ansible roles and playbooks, inventories, Pulumi programs and secrets handling
code included, merges on the reviewer App's approval and green CI. The standards template's lines
are the file's final lines (SYNC-1). A release is a kind of path or one file named in full, and the
rows of a block are in order, so adding a row for one more file edits no list here.
```

## Block 2 (source lines 217-222)

```text
Why a workflow or action file stays owned, read from its own text.

A file stays owned when it names a secret other than GITHUB_TOKEN, carries an environment,
grants any write permission, has no explicit permissions block, or declares secrets on
workflow_call.
```
